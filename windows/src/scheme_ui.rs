//! Auto-Type 方案界面层：编辑器、摘要卡、执行前预览、进度与报告、帮助。
//!
//! 本文件只负责「显示与收集用户操作」：不直接修改数据库、也不启动执行线程；
//! 所有落盘与执行都由 `app.rs` 在弹窗返回结果后完成。这样弹窗内部只借用局部状态，
//! 不会与 `OnePassApp` 的其它字段产生借用冲突。

use eframe::egui::{
    self, Align, Color32, CornerRadius, Id, Layout, Margin, RichText, Sense, Stroke, Ui, pos2, vec2,
};
use keepass::Database;
use keepass::db::{EntryId, GroupId};
use std::time::Instant;

use crate::autotype::StopReason;
use crate::kdbx;
use crate::scheme::{
    self, CompiledPlan, Condition, EffectiveScheme, FieldRef, Scheme, SchemeError, SchemeImpact,
    SchemeSource, Step, StepAction,
};
use crate::theme::{self, BtnKind, Icon};

/// 当前方案摘要最多显示几行步骤（其余折叠成「…还有 N 步」）
const SUMMARY_MAX_LINES: usize = 4;

// ===================== 纯数据：预览与报告 =====================

/// 执行方案的一个目标：某个条目或某个分组（根分组即「全局设置」）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SchemeTarget {
    Entry(EntryId),
    Group(GroupId),
}

/// 恢复跟随 / 恢复默认的确认弹窗内容。
#[derive(Debug, Clone)]
pub struct RestorePrompt {
    pub target: SchemeTarget,
    pub title: String,
    pub body: String,
    pub confirm_label: String,
}

// ===================== 编辑器 =====================

/// 编辑器的动作结果，由 `app.rs` 消费。
#[derive(Debug, Clone)]
pub enum EditorAction {
    /// 继续编辑（什么都没有发生）
    None,
    /// 关闭，不保存
    Close,
    /// 保存该层方案
    Save(Scheme),
    /// 恢复跟随上层 / 恢复默认
    Restore,
    /// 打开「方案怎么用？」帮助
    Help,
}

/// 当前层已有的自有数据。
enum OwnLayer {
    Scheme(Scheme),
    Legacy(String),
    Broken,
    None,
}

fn entry_own_layer(db: &Database, id: EntryId) -> Option<OwnLayer> {
    let e = db
        .entry(id)
        .or_else(|| db.iter_all_entries().find(|e| e.id() == id))?;
    match scheme::read_custom(&e.custom_data) {
        Some(Ok(s)) => Some(OwnLayer::Scheme(s)),
        Some(Err(_)) => Some(OwnLayer::Broken),
        None => {
            let legacy = e
                .autotype
                .as_ref()
                .and_then(|a| a.default_sequence.as_ref())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            match legacy {
                Some(seq) => Some(OwnLayer::Legacy(seq)),
                None => Some(OwnLayer::None),
            }
        }
    }
}

fn group_own_layer(db: &Database, gid: GroupId) -> Option<OwnLayer> {
    let g = db.group(gid)?;
    match scheme::read_custom(&g.custom_data) {
        Some(Ok(s)) => Some(OwnLayer::Scheme(s)),
        Some(Err(_)) => Some(OwnLayer::Broken),
        None => {
            let legacy = g
                .default_autotype_sequence
                .as_ref()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            match legacy {
                Some(seq) => Some(OwnLayer::Legacy(seq)),
                None => Some(OwnLayer::None),
            }
        }
    }
}

/// 方案编辑器状态。
#[derive(Debug, Clone)]
pub struct SchemeEditor {
    pub target: SchemeTarget,
    /// 供弹窗显示的作用对象（不持有数据库引用）
    pub target_label: String,
    /// 「本条目」/「此分组」/「全局设置」
    pub what: &'static str,
    /// 目标是否为根分组（全局设置）
    pub is_root: bool,
    /// 正在编辑的方案
    pub draft: Scheme,
    /// 打开编辑器时的方案（用于判断是否有未保存修改）
    pub original: Scheme,
    /// 「等待」步骤的毫秒数原始文本（与 `draft` 同步解析）
    pub wait_texts: Vec<String>,
    /// 该层是否已有自己的方案（新建 vs 编辑）
    pub editing: bool,
    /// 原有方案数据损坏，用默认值占位
    pub broken: bool,
    /// 新建时复制自哪一层：`Some("全局设置「默认方案」")`
    pub copied_from: Option<String>,
    /// 保存后的影响范围（分组/全局）
    pub impact: Option<SchemeImpact>,
    /// 「恢复跟随上层」时可用的说明
    pub restore_text: Option<String>,
    /// 保存校验错误
    pub error: Option<SchemeError>,
    /// 内联确认：恢复跟随
    pub confirm_restore: bool,
    /// 内联确认：放弃未保存修改
    pub confirm_close: bool,
}

fn wait_text_of(ms: u64) -> String {
    ms.to_string()
}

/// 解析「等待」输入框的文本。错误时返回 `(0, false)`。
pub fn parse_wait_ms(text: &str) -> (u64, bool) {
    let t = text.trim();
    if t.is_empty() {
        return (0, false);
    }
    match t.parse::<u64>() {
        Ok(v) if v <= scheme::MAX_WAIT_MS => (v, true),
        _ => (0, false),
    }
}

fn wait_texts_of(scheme: &Scheme) -> Vec<String> {
    scheme
        .steps
        .iter()
        .map(|s| match &s.action {
            StepAction::Wait { ms } => wait_text_of(*ms),
            _ => String::new(),
        })
        .collect()
}

/// 重新对齐 wait_texts 长度与步骤数量。
fn sync_wait_texts(ed: &mut SchemeEditor) {
    ed.wait_texts.resize(ed.draft.steps.len(), String::new());
    for (i, step) in ed.draft.steps.iter().enumerate() {
        if let StepAction::Wait { ms } = &step.action {
            if ed.wait_texts[i].trim().is_empty() {
                ed.wait_texts[i] = wait_text_of(*ms);
            }
        }
    }
}

impl SchemeEditor {
    /// 是否存在未保存修改（或等待输入框有非法/未同步文本）
    pub fn is_dirty(&self) -> bool {
        self.draft != self.original || self.wait_texts_differ()
    }

    fn wait_texts_differ(&self) -> bool {
        if self.wait_texts.len() != self.draft.steps.len() {
            return true;
        }
        self.draft
            .steps
            .iter()
            .enumerate()
            .any(|(i, s)| match &s.action {
                StepAction::Wait { ms } => {
                    let (v, ok) = parse_wait_ms(self.wait_texts.get(i).map(String::as_str).unwrap_or(""));
                    !ok || v != *ms
                }
                _ => false,
            })
    }
}

/// 为某个条目或分组构建编辑器状态；找不到条目/分组时返回 `None`。
pub fn editor_for(db: &Database, target: &SchemeTarget) -> Option<SchemeEditor> {
    match target {
        SchemeTarget::Entry(id) => {
            let eff = kdbx::effective_scheme(db, *id)?;
            let own = entry_own_layer(db, *id).unwrap_or(OwnLayer::None);
            let (draft, original, editing, broken, copied_from) = match own {
                OwnLayer::Scheme(s) => (s.clone(), s, true, false, None),
                OwnLayer::Legacy(seq) => {
                    let s = Scheme::legacy(&seq, "旧版自定义序列");
                    (s.clone(), s, true, false, None)
                }
                OwnLayer::Broken => {
                    let s = Scheme::builtin();
                    (s.clone(), s, true, true, None)
                }
                OwnLayer::None => {
                    let copied = format!("{}「{}」", eff.source_label(), eff.scheme.name);
                    (eff.scheme.clone(), eff.scheme.clone(), false, false, Some(copied))
                }
            };
            let wait_texts = wait_texts_of(&draft);
            let restore_text = if editing {
                Some(restore_text_for(db, target, &eff))
            } else {
                None
            };
            Some(SchemeEditor {
                target: target.clone(),
                target_label: target_label(target, db),
                what: "本条目",
                is_root: false,
                draft,
                original,
                wait_texts,
                editing,
                broken,
                copied_from,
                impact: None,
                restore_text,
                error: None,
                confirm_restore: false,
                confirm_close: false,
            })
        }
        SchemeTarget::Group(gid) => {
            let eff = kdbx::effective_group_scheme(db, *gid)?;
            let root = db.group(*gid).is_none_or(|g| g.parent().is_none());
            let own = group_own_layer(db, *gid).unwrap_or(OwnLayer::None);
            let (draft, original, editing, broken, copied_from) = match own {
                OwnLayer::Scheme(s) => (s.clone(), s, true, false, None),
                OwnLayer::Legacy(seq) => {
                    let s = Scheme::legacy(&seq, "旧版分组序列");
                    (s.clone(), s, true, false, None)
                }
                OwnLayer::Broken => {
                    let s = Scheme::builtin();
                    (s.clone(), s, true, true, None)
                }
                OwnLayer::None => {
                    // 根分组的「上层」就是内置默认方案
                    let copied = if root && eff.is_builtin() {
                        "内置默认方案「默认方案」".to_string()
                    } else {
                        format!("{}「{}」", eff.source_label(), eff.scheme.name)
                    };
                    let base = if eff.error.is_some() {
                        Scheme::builtin()
                    } else {
                        eff.scheme.clone()
                    };
                    (base.clone(), base, false, false, Some(copied))
                }
            };
            let wait_texts = wait_texts_of(&draft);
            let impact = if root {
                Some(kdbx::global_scheme_impact(db))
            } else {
                Some(kdbx::group_scheme_impact(db, *gid))
            };
            let what = if root { "全局设置" } else { "此分组" };
            let restore_text = if editing {
                Some(restore_text_for(db, target, &eff))
            } else {
                None
            };
            Some(SchemeEditor {
                target: target.clone(),
                target_label: target_label(target, db),
                what,
                is_root: root,
                draft,
                original,
                wait_texts,
                editing,
                broken,
                copied_from,
                impact,
                restore_text,
                error: None,
                confirm_restore: false,
                confirm_close: false,
            })
        }
    }
}

/// 「恢复跟随」会变成什么方案。
fn restore_text_for(db: &Database, target: &SchemeTarget, eff: &EffectiveScheme) -> String {
    let upper = match target {
        SchemeTarget::Entry(id) => {
            // 条目跟随的「上层」= 父分组的生效方案
            let parent = db
                .entry(*id)
                .or_else(|| db.iter_all_entries().find(|e| e.id() == *id))
                .map(|e| e.parent().id());
            parent
                .and_then(|gid| kdbx::effective_group_scheme(db, gid))
                .unwrap_or_else(EffectiveScheme::builtin)
        }
        SchemeTarget::Group(gid) => {
            // 分组的「上层」= 父分组的生效方案；根分组的「上层」= 内置默认
            let parent = db.group(*gid).and_then(|g| g.parent().map(|p| p.id()));
            match parent {
                Some(pid) => {
                    kdbx::effective_group_scheme(db, pid).unwrap_or_else(EffectiveScheme::builtin)
                }
                None => EffectiveScheme::builtin(),
            }
        }
    };
    let _ = eff;
    let src = if upper.is_builtin() {
        "内置默认方案".to_string()
    } else {
        upper.source_label()
    };
    let state = upper.state_label();
    if upper.is_builtin() {
        format!("恢复后使用内置默认方案「{}」（{}）。", upper.scheme.name, scheme::describe_action(&StepAction::Template { template: crate::sequence::DEFAULT_SEQUENCE.to_string() }))
    } else if upper.error.is_some() {
        format!("恢复后继承{}的方案「{}」（当前该方案有误，需要先修复）。", src, upper.scheme.name)
    } else {
        format!(
            "恢复后继承{}的方案「{}」（{}）。",
            src,
            upper.scheme.name,
            state
        )
    }
}

fn target_what(target: &SchemeTarget, db: &Database) -> &'static str {
    match target {
        SchemeTarget::Entry(_) => "本条目",
        SchemeTarget::Group(gid) => {
            if db.group(*gid).is_none_or(|g| g.parent().is_none()) {
                "全局设置"
            } else {
                "此分组"
            }
        }
    }
}

fn target_label(target: &SchemeTarget, db: &Database) -> String {
    match target {
        SchemeTarget::Entry(id) => {
            let t = kdbx::entry_fields(db, *id)
                .map(|f| f.title)
                .unwrap_or_default();
            let t = t.trim();
            if t.is_empty() {
                "未命名条目".to_string()
            } else {
                format!("条目「{}」", truncate_chars(t, 24))
            }
        }
        SchemeTarget::Group(gid) => {
            let g = db.group(*gid);
            match g {
                Some(g) if g.parent().is_none() => "全局设置（根分组）".to_string(),
                Some(g) => format!("分组「{}」", truncate_chars(g.name.trim(), 24)),
                None => "分组".to_string(),
            }
        }
    }
}

// ===================== 简介字符串工具 =====================

fn truncate_chars(s: &str, max: usize) -> String {
    let s = s.trim();
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max).collect();
        out.push('…');
        out
    }
}

fn push_wrapped(ui: &mut Ui, text: &str, color: Color32, size: f32) {
    ui.add(
        egui::Label::new(RichText::new(text).font(theme::regular(size)).color(color)).wrap(),
    );
}

fn pill(ui: &mut Ui, text: &str, fg: Color32, bg: Color32) {
    let font = theme::medium(11.0);
    let galley = ui.painter().layout_no_wrap(text.to_string(), font, fg);
    let size = vec2(galley.size().x + 16.0, galley.size().y + 6.0);
    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
    ui.painter().rect_filled(rect, CornerRadius::same(7), bg);
    ui.painter().galley(
        pos2(rect.left() + 8.0, rect.top() + 3.0),
        galley,
        fg,
    );
}

/// 状态 pill 的颜色：有误→红，已单独设置→强调色，跟随→中性。
fn pill_colors(eff: &EffectiveScheme) -> (Color32, Color32) {
    if eff.error.is_some() {
        (theme::danger(), theme::danger_soft())
    } else if eff.is_following() {
        (theme::text2(), theme::subtle_surface())
    } else {
        (theme::accent(), theme::accent_soft())
    }
}

// ===================== 执行前预览 =====================

/// 确认弹窗里的一行执行计划。
#[derive(Debug, Clone)]
pub struct PlanLine {
    pub text: String,
    /// 条件是否满足（false 显示为弱化色）
    pub will_run: bool,
}

/// 执行前预览（只存展示文字，不留明文动作）。
#[derive(Debug, Clone, Default)]
pub struct PlanPreview {
    pub summary: String,
    pub lines: Vec<PlanLine>,
    /// 「第 2、4 步将跳过」
    pub skipped_note: Option<String>,
    pub has_work: bool,
}

/// 把编译后的计划转成纯展示数据（不克隆任何动作/明文）。
pub fn preview_plan(plan: &CompiledPlan) -> PlanPreview {
    let lines = plan
        .steps
        .iter()
        .map(|s| PlanLine {
            text: s.display_line(),
            will_run: s.condition_met,
        })
        .collect();
    let skipped_note = plan
        .skipped_text()
        .map(|t| format!("{t}的条件不满足，将跳过"));
    PlanPreview {
        summary: plan.summary_line(),
        lines,
        skipped_note,
        has_work: plan.has_work(),
    }
}

/// 被跳过步骤的说明（用于报告）。
pub fn skipped_notes(plan: &CompiledPlan) -> Vec<String> {
    plan.steps
        .iter()
        .filter(|s| !s.condition_met)
        .map(|s| format!("#{} {}：{}", s.index, s.name, s.condition_text))
        .collect()
}

// ===================== 进度与报告 =====================

/// 正在执行中的进度状态（内嵌卡片，不阻塞界面）。
#[derive(Debug, Clone)]
pub struct AtProgress {
    pub entry_title: String,
    pub window_title: String,
    pub total: usize,
    /// 已完成的步骤数
    pub completed: usize,
    /// 正在执行的步骤（1-based；0 = 尚未开始，准备中）
    pub current_step: usize,
    pub current_name: String,
    pub skipped: Vec<usize>,
    pub skipped_notes: Vec<String>,
    /// 已点「停止输入」，等待后台线程收尾
    pub stopping: bool,
}

impl AtProgress {
    pub fn new(
        entry_title: &str,
        window_title: &str,
        total: usize,
        skipped: Vec<usize>,
        skipped_notes: Vec<String>,
    ) -> Self {
        Self {
            entry_title: entry_title.to_string(),
            window_title: window_title.to_string(),
            total,
            completed: 0,
            current_step: 0,
            current_name: String::new(),
            skipped,
            skipped_notes,
            stopping: false,
        }
    }

    /// 进度条比例（0..=1）
    pub fn fraction(&self) -> f32 {
        if self.total == 0 {
            return 0.0;
        }
        let done = self.completed.min(self.total) as f32;
        (done / self.total as f32).clamp(0.0, 1.0)
    }

    /// 进度说明一行
    pub fn status_line(&self) -> String {
        if self.stopping {
            return "正在停止，等待当前步骤结束…".to_string();
        }
        if self.current_step == 0 {
            "准备中…正在等待目标窗口回到前台".to_string()
        } else {
            format!(
                "正在执行第 {} / {} 步「{}」",
                self.current_step, self.total, self.current_name
            )
        }
    }
}

/// 一次自动输入的最终结果分类。
#[derive(Debug, Clone)]
pub enum AtOutcome {
    Success {
        executed: usize,
        total: usize,
        skipped: Vec<usize>,
        skipped_notes: Vec<String>,
        elapsed_ms: u128,
    },
    Nothing {
        total: usize,
        skipped: Vec<usize>,
        skipped_notes: Vec<String>,
    },
    Stopped {
        step: usize,
        total: usize,
        name: String,
        reason: StopReason,
        in_step: bool,
    },
    Failed {
        step: usize,
        total: usize,
        name: String,
        reason: String,
        hint: String,
    },
}

/// 一次自动输入结束后的结果报告卡。
#[derive(Debug, Clone)]
pub struct AtReport {
    pub entry_title: String,
    pub window_title: String,
    pub outcome: AtOutcome,
    pub created: Instant,
}

fn step_refs(skipped: &[usize]) -> String {
    if skipped.is_empty() {
        return String::new();
    }
    let nums: Vec<String> = skipped.iter().map(|n| n.to_string()).collect();
    format!("第 {} 步", nums.join("、"))
}

impl AtReport {
    pub fn success(
        entry_title: &str,
        window_title: &str,
        executed: usize,
        total: usize,
        skipped: Vec<usize>,
        skipped_notes: Vec<String>,
        elapsed_ms: u128,
    ) -> Self {
        Self {
            entry_title: entry_title.to_string(),
            window_title: window_title.to_string(),
            outcome: AtOutcome::Success {
                executed,
                total,
                skipped,
                skipped_notes,
                elapsed_ms,
            },
            created: Instant::now(),
        }
    }

    pub fn nothing(
        entry_title: &str,
        window_title: &str,
        total: usize,
        skipped: Vec<usize>,
        skipped_notes: Vec<String>,
    ) -> Self {
        Self {
            entry_title: entry_title.to_string(),
            window_title: window_title.to_string(),
            outcome: AtOutcome::Nothing {
                total,
                skipped,
                skipped_notes,
            },
            created: Instant::now(),
        }
    }

    pub fn stopped(
        entry_title: &str,
        window_title: &str,
        step: usize,
        total: usize,
        name: &str,
        reason: StopReason,
        in_step: bool,
    ) -> Self {
        Self {
            entry_title: entry_title.to_string(),
            window_title: window_title.to_string(),
            outcome: AtOutcome::Stopped {
                step,
                total,
                name: name.to_string(),
                reason,
                in_step,
            },
            created: Instant::now(),
        }
    }

    pub fn failed(
        entry_title: &str,
        window_title: &str,
        step: usize,
        total: usize,
        name: &str,
        reason: &str,
        hint: &str,
    ) -> Self {
        Self {
            entry_title: entry_title.to_string(),
            window_title: window_title.to_string(),
            outcome: AtOutcome::Failed {
                step,
                total,
                name: name.to_string(),
                reason: reason.to_string(),
                hint: hint.to_string(),
            },
            created: Instant::now(),
        }
    }

    /// 标题
    pub fn title(&self) -> &'static str {
        match &self.outcome {
            AtOutcome::Success { .. } => "自动输入完成",
            AtOutcome::Nothing { .. } => "没有可执行的步骤",
            AtOutcome::Stopped { .. } => "已停止自动输入",
            AtOutcome::Failed { .. } => "自动输入失败",
        }
    }

    /// 标题与强调色
    pub fn tone(&self) -> (Icon, Color32, Color32) {
        match &self.outcome {
            AtOutcome::Success { .. } => (Icon::Check, theme::accent(), theme::accent_soft()),
            AtOutcome::Nothing { .. } | AtOutcome::Stopped { .. } => {
                (Icon::Warning, theme::warn(), theme::warn_soft())
            }
            AtOutcome::Failed { .. } => (Icon::Warning, theme::danger(), theme::danger_soft()),
        }
    }

    /// 目标行：「已向「窗口」输入条目「条目」」
    pub fn target_line(&self) -> String {
        format!(
            "目标窗口「{}」 · 条目「{}」",
            truncate_chars(&self.window_title, 34),
            truncate_chars(&self.entry_title, 26)
        )
    }

    /// 多行明细
    pub fn details(&self) -> Vec<String> {
        let mut out = Vec::new();
        match &self.outcome {
            AtOutcome::Success {
                executed,
                total,
                skipped,
                skipped_notes,
                elapsed_ms,
            } => {
                let secs = (*elapsed_ms as f64 / 1000.0).max(0.0);
                let mut line = format!("已执行 {executed} / {total} 步");
                if !skipped.is_empty() {
                    line.push_str(&format!("，跳过 {}", step_refs(skipped)));
                }
                line.push_str(&format!("，用时 {secs:.1} 秒。"));
                out.push(line);
                for n in skipped_notes {
                    out.push(format!("跳过 · {n}"));
                }
                if *executed == 0 {
                    out.push("没有步骤实际输入了内容。".to_string());
                }
            }
            AtOutcome::Nothing {
                total,
                skipped_notes,
                ..
            } => {
                out.push(format!(
                    "全部 {total} 步的条件都不满足，未输入任何内容。"
                ));
                for n in skipped_notes {
                    out.push(format!("跳过 · {n}"));
                }
            }
            AtOutcome::Stopped {
                step,
                total,
                name,
                reason,
                in_step,
            } => {
                out.push(format!("原因：{}", reason.label()));
                if *step == 0 {
                    out.push("尚未开始输入，没有内容被键入。".to_string());
                } else {
                    out.push(format!("停在：第 {step} / {total} 步「{name}」"));
                    if *in_step {
                        out.push(
                            "这一步可能已输入部分内容，请检查目标窗口；已完成的步骤不会自动撤销。"
                                .to_string(),
                        );
                    } else {
                        out.push("这一步尚未开始，已完成的步骤不会自动撤销。".to_string());
                    }
                }
            }
            AtOutcome::Failed {
                step,
                total,
                name,
                reason,
                hint,
            } => {
                if *step == 0 {
                    out.push(reason.clone());
                } else {
                    out.push(format!("第 {step} / {total} 步「{name}」失败：{reason}"));
                }
                if !hint.trim().is_empty() {
                    out.push(format!("建议：{}", hint.trim()));
                }
                out.push("已执行的步骤不会自动撤销。".to_string());
            }
        }
        out
    }
}

/// 工作区顶部进度/报告卡片的动作结果。
#[derive(Debug, Clone, Copy, Default)]
pub struct BannerAction {
    /// 用户点了「停止输入」
    pub stop: bool,
    /// 用户点了「知道了」
    pub dismiss: bool,
}

// ===================== 帮助文案（可测试） =====================

pub const HELP_TITLE: &str = "自动输入方案怎么用？";

/// 帮助弹窗的分节内容：`(小标题, 段落列表)`。`mono` 为 true 的段落用等宽字体显示。
pub fn help_sections() -> Vec<(&'static str, Vec<(&'static str, bool)>)> {
    vec![
        (
            "方案是什么",
            vec![
                (
                    "一个自动输入方案由若干「步骤」组成：输入文本（可带占位符）、等待、清空输入框。每一步都可以附加执行条件——条件不满足时只跳过该步，继续后面的步骤。",
                    false,
                ),
                (
                    "不用新建方案也能用：没有单独设置时，条目使用上层（分组 → 全局设置 → 内置默认）的方案。内置默认 = 用户名 → Tab → 密码 → Enter。",
                    false,
                ),
            ],
        ),
        (
            "继承顺序（从高到低）",
            vec![
                (
                    "窗口关联里的专属序列（仅对该窗口生效）→ 本条目单独设置的方案 → 旧版条目自定义序列 → 最近的分组 → 上级分组 → 全局设置（根分组）→ 内置默认方案。",
                    false,
                ),
                (
                    "改上层方案会影响所有跟随它的条目；已经单独设置的条目不受影响。编辑器会实时显示影响范围。",
                    false,
                ),
                (
                    "「恢复跟随」只删除本层设置，不会改动上层方案；对根分组则是恢复内置默认。",
                    false,
                ),
            ],
        ),
        (
            "在哪里设置",
            vec![
                (
                    "条目：选中条目 → 右侧「自动输入（Auto-Type）」卡片 →「单独设置…」或「编辑方案…」。",
                    false,
                ),
                (
                    "分组：在侧栏分组上右键 →「自动输入方案…」。根分组的方案就是「全局设置」，也可以在 设置 → Auto-Type → 全局方案 里编辑。",
                    false,
                ),
            ],
        ),
        (
            "怎么执行",
            vec![
                (
                    "按全局热键（默认 Ctrl+Alt+X）或在条目里点「自动输入」。开启「执行前显示确认弹窗」时，会先列出生效方案、来源与每一步是否满足条件。",
                    false,
                ),
                (
                    "输入开始后，顶部进度卡随时可点「停止输入」；若前台窗口切走（焦点离开目标窗口），也会立刻停止。",
                    false,
                ),
                (
                    "结束后会给出结果报告：完成了哪些步骤、跳过了哪些、停在第几步；失败时指出是哪一步和建议的处理方式。",
                    false,
                ),
            ],
        ),
        (
            "占位符（会被替换成条目的值）",
            vec![
                (
                    "{USERNAME} {PASSWORD} {TITLE} {URL} {URL:HOST} {URL:SCM} {URL:PATH} {NOTES} {TOTP} {S:字段名} {GROUP_PATH} {DB_NAME}",
                    true,
                ),
                (
                    "例如 {URL:HOST} 只取出网址的主机名。字段值里的花括号不会被再次解释。",
                    false,
                ),
            ],
        ),
        (
            "按键与特殊命令",
            vec![
                (
                    "{TAB} {ENTER} {ESC} {UP} {DOWN} {LEFT} {RIGHT} {BACKSPACE} {DELETE} {HOME} {END} {PGUP} {PGDN} {SPACE} {F1}…{F12}",
                    true,
                ),
                (
                    "{DELAY 500} 表示在这里原地等待 500 毫秒；{CLEARFIELD} 清空当前输入框。",
                    false,
                ),
                (
                    "修饰符：+ 表示 Shift，^ 表示 Ctrl，% 表示 Alt，例如 ^a 是全选、%{F4} 是 Alt+F4。",
                    false,
                ),
            ],
        ),
        (
            "示例",
            vec![
                (
                    "{USERNAME}{TAB}{DELAY 400}{PASSWORD}{ENTER}",
                    true,
                ),
                (
                    "分步写法更容易定位问题：第 1 步「输入用户名」{USERNAME}；第 2 步「等待」挂载「窗口标题包含「登录」」；第 3 步「输入密码」{PASSWORD}{ENTER}。",
                    false,
                ),
            ],
        ),
        (
            "安全与边界",
            vec![
                (
                    "方案只有顺序步骤，没有分支或循环；条件只决定「这一步是否执行」。",
                    false,
                ),
                (
                    "预览与报告只显示步骤名与动作类型，不会显示密码等字段值；方案保存在 KDBX 的 custom_data 里，随数据库一起加密、一起同步。",
                    false,
                ),
                (
                    "自动输入开始时会按那一刻的方案编译一次；执行过程中修改或恢复方案只影响下一次输入，不会改变正在进行的这一次。要立即中止，请点进度卡上的「停止输入」，或切走目标窗口。",
                    false,
                ),
            ],
        ),
    ]
}

// ===================== 帮助、恢复确认与编辑器弹窗 =====================

/// 「方案怎么用？」帮助弹窗（只读）。返回是否应关闭。
pub fn scheme_help_modal(ctx: &egui::Context) -> bool {
    let mut close = false;
    let enter = ctx.input(|i| i.key_pressed(egui::Key::Enter));
    theme::modal(ctx, "scheme_help", 580.0, |ui| {
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(vec2(40.0, 40.0), Sense::hover());
            ui.painter().circle_filled(r.center(), 20.0, theme::accent_soft());
            theme::draw_icon(ui.painter(), Icon::Info, r.center(), 19.0, theme::accent());
            ui.add_space(6.0);
            ui.vertical(|ui| {
                theme::modal_header(
                    ui,
                    HELP_TITLE,
                    "步骤 + 条件组合成方案；上层设置自动作用于跟随它的条目。",
                );
            });
        });
        ui.add_space(10.0);
        // 正文滚动区在上、按钮行在下：按钮始终贴在卡片底部，正文不会被挤出卡片。
        egui::ScrollArea::vertical()
            .id_salt("scheme_help_scroll")
            .max_height(400.0)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                for (title, paras) in help_sections() {
                    ui.add_space(2.0);
                    ui.label(
                        RichText::new(title)
                            .font(theme::semibold(12.5))
                            .color(theme::text()),
                    );
                    ui.add_space(3.0);
                    for (text, mono) in paras {
                        if mono {
                            egui::Frame::new()
                                .fill(theme::field_soft())
                                .corner_radius(CornerRadius::same(7))
                                .inner_margin(Margin::symmetric(10, 7))
                                .show(ui, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(text)
                                                .font(theme::mono(11.5))
                                                .color(theme::text()),
                                        )
                                        .wrap(),
                                    );
                                });
                        } else {
                            push_wrapped(ui, text, theme::text2(), 12.0);
                        }
                        ui.add_space(4.0);
                    }
                    ui.add_space(4.0);
                }
                ui.add_space(4.0);
            });
        ui.add_space(2.0);
        theme::modal_actions(ui, |ui| {
            if theme::btn(ui, "知道了", BtnKind::Primary).clicked() {
                close = true;
            }
        });
    });
    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) || enter {
        close = true;
    }
    close
}

/// 恢复跟随 / 恢复默认的确认弹窗。返回 `Some(true)` 确认、`Some(false)` 取消、`None` 继续显示。
pub fn restore_modal(ctx: &egui::Context, prompt: &RestorePrompt) -> Option<bool> {
    let mut confirm = false;
    let mut cancel = false;
    let enter = ctx.input(|i| i.key_pressed(egui::Key::Enter));
    theme::modal(ctx, "scheme_restore", 440.0, |ui| {
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(vec2(40.0, 40.0), Sense::hover());
            ui.painter().circle_filled(r.center(), 20.0, theme::warn_soft());
            theme::draw_icon(ui.painter(), Icon::Warning, r.center(), 19.0, theme::warn());
            ui.add_space(6.0);
            ui.vertical(|ui| {
                theme::modal_header(ui, &prompt.title, "");
            });
        });
        ui.add_space(10.0);
        push_wrapped(ui, &prompt.body, theme::text(), 12.5);
        ui.add_space(6.0);
        theme::modal_actions(ui, |ui| {
            if theme::btn(ui, "取消", BtnKind::Secondary).clicked() {
                cancel = true;
            }
            if theme::btn(ui, &prompt.confirm_label, BtnKind::DangerSoft).clicked() {
                confirm = true;
            }
        });
    });
    if ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
        cancel = true;
    }
    if confirm || (enter && !cancel) {
        Some(true)
    } else if cancel {
        Some(false)
    } else {
        None
    }
}

/// 构建「恢复跟随 / 恢复默认」确认内容；该层没有自有设置时返回 None。
pub fn restore_prompt(db: &Database, target: &SchemeTarget) -> Option<RestorePrompt> {
    match target {
        SchemeTarget::Entry(id) => {
            let editing = matches!(
                entry_own_layer(db, *id),
                Some(OwnLayer::Scheme(_)) | Some(OwnLayer::Legacy(_)) | Some(OwnLayer::Broken)
            );
            if !editing {
                return None;
            }
            let title_text = kdbx::entry_fields(db, *id)
                .map(|f| f.title)
                .filter(|t| !t.trim().is_empty())
                .unwrap_or_else(|| "未命名条目".to_string());
            let eff = kdbx::effective_scheme(db, *id).unwrap_or_else(EffectiveScheme::builtin);
            let after = restore_text_for(db, target, &eff);
            Some(RestorePrompt {
                target: target.clone(),
                title: "恢复跟随上层方案？".to_string(),
                body: format!(
                    "将删除条目「{}」单独设置的方案（含旧版自定义序列），不会改动上层方案。{after}",
                    truncate_chars(&title_text, 24)
                ),
                confirm_label: "恢复跟随".to_string(),
            })
        }
        SchemeTarget::Group(gid) => {
            let editing = matches!(
                group_own_layer(db, *gid),
                Some(OwnLayer::Scheme(_)) | Some(OwnLayer::Legacy(_)) | Some(OwnLayer::Broken)
            );
            if !editing {
                return None;
            }
            let is_root = db.group(*gid).is_none_or(|g| g.parent().is_none());
            let eff = kdbx::effective_group_scheme(db, *gid).unwrap_or_else(EffectiveScheme::builtin);
            if is_root {
                let imp = kdbx::global_scheme_impact(db);
                let mine_following: usize = imp.following;
                let mine_custom = imp.custom;
                let mut body = format!(
                    "将删除根分组的全局方案（含旧版全局序列），恢复为内置默认方案「默认方案」（用户名 → Tab → 密码 → Enter）。"
                );
                if mine_following > 0 {
                    body.push_str(&format!(
                        "{} 个跟随全局设置的条目将改为使用默认方案",
                        mine_following
                    ));
                } else {
                    body.push_str("当前没有条目跟随全局设置");
                }
                if mine_custom > 0 {
                    body.push_str(&format!("；已单独设置的 {} 个不受影响。", mine_custom));
                } else {
                    body.push('。');
                }
                Some(RestorePrompt {
                    target: target.clone(),
                    title: "恢复默认方案？".to_string(),
                    body,
                    confirm_label: "恢复默认".to_string(),
                })
            } else {
                let gname = db
                    .group(*gid)
                    .map(|g| g.name.clone())
                    .unwrap_or_default();
                let imp = kdbx::group_scheme_impact(db, *gid);
                let after = restore_text_for(db, target, &eff);
                let mut body = format!(
                    "将删除分组「{}」单独设置的方案（含旧版分组序列），不会改动上层方案。{}",
                    truncate_chars(&gname, 24),
                    imp.restore_sentence("此分组")
                );
                if !body.ends_with('。') {
                    body.push('。');
                }
                body.push_str(&after);
                Some(RestorePrompt {
                    target: target.clone(),
                    title: "恢复跟随上层方案？".to_string(),
                    body,
                    confirm_label: "恢复跟随".to_string(),
                })
            }
        }
    }
}

/// 在弹窗里画一个内联确认条：`(确认, 取消)` 两个按钮。返回 `(confirmed, cancelled)`。
fn inline_confirm_row(
    ui: &mut Ui,
    text: &str,
    confirm_label: &str,
    cancel_label: &str,
    destructive: bool,
) -> (bool, bool) {
    let mut confirmed = false;
    let mut cancelled = false;
    let width = ui.available_width().max(80.0);
    egui::Frame::new()
        .fill(if destructive {
            theme::warn_soft()
        } else {
            theme::field_soft()
        })
        .corner_radius(CornerRadius::same(9))
        .stroke(Stroke::new(1.0, theme::sep()))
        .inner_margin(Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.set_width(width - 24.0);
            push_wrapped(ui, text, theme::text(), 12.0);
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if theme::btn(ui, cancel_label, BtnKind::Secondary).clicked() {
                    cancelled = true;
                }
                let kind = if destructive {
                    BtnKind::DangerSoft
                } else {
                    BtnKind::Primary
                };
                if theme::btn(ui, confirm_label, kind).clicked() {
                    confirmed = true;
                }
            });
        });
    (confirmed, cancelled)
}

/// 编辑器弹窗：读取 `ed` 并返回本帧的动作（不直接改数据库）。
pub fn scheme_editor_modal(ctx: &egui::Context, ed: &mut SchemeEditor) -> EditorAction {
    let mut action = EditorAction::None;
    let mut want_save = false;
    let mut want_cancel = false;

    theme::modal(ctx, "scheme_editor", 640.0, |ui| {
        // ---------- 头部 ----------
        let (title, subtitle) = if ed.editing {
            ("编辑自动输入方案", format!("{} · 修改只作用于这一层，保存后才会写入数据库。", ed.target_label))
        } else {
            (
                "单独设置自动输入方案",
                format!("{} · 当前跟随上层设置；保存后只在这一层单独生效。", ed.target_label),
            )
        };
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(vec2(42.0, 42.0), Sense::hover());
            ui.painter().circle_filled(r.center(), 21.0, theme::accent_soft());
            theme::draw_icon(ui.painter(), Icon::Shield, r.center(), 20.0, theme::accent());
            ui.add_space(6.0);
            ui.vertical(|ui| {
                theme::modal_header(ui, title, &subtitle);
            });
        });
        ui.add_space(8.0);

        // ---------- 各提示条 ----------
        if ed.broken {
            theme::error_banner(
                ui,
                "原有方案数据无法读取（可能已损坏或由更新的版本写入）。已用内置默认方案填充；保存会覆盖原有数据，恢复跟随则会删除它。",
            );
            ui.add_space(6.0);
        }
        if let Some(from) = &ed.copied_from {
            theme::info_banner(
                ui,
                &format!(
                    "已从「{}」复制当前生效的方案。保存后只作用于这一层，上层方案不会被修改；不改任何步骤直接保存，也会把这份方案固定为这一层自己的设置。",
                    from
                ),
            );
            ui.add_space(6.0);
        }
        if let Some(imp) = &ed.impact {
            let text = imp.sentence(ed.what);
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(vec2(14.0, 14.0), Sense::hover());
                theme::draw_icon(ui.painter(), Icon::Info, r.center(), 13.0, theme::text3());
                ui.add_space(2.0);
                push_wrapped(ui, &text, theme::text2(), 11.5);
            });
            ui.add_space(6.0);
        }
        if let Some(err) = &ed.error {
            theme::error_banner(ui, &err.to_string());
            ui.add_space(6.0);
        }
        if ed.confirm_restore {
            // 编辑器里有未保存的修改时，恢复跟随会连这些修改一起丢掉 → 说明清楚并改确认按钮文案
            let dirty = ed.is_dirty();
            let (text, confirm_label) = if dirty {
                (
                    "有尚未保存的修改。恢复跟随会丢弃这些修改，并删除本层单独设置的方案、改为继承上层方案；不会改动上层方案。",
                    "丢弃修改并恢复跟随",
                )
            } else {
                (
                    ed.restore_text
                        .as_deref()
                        .unwrap_or("将删除本层单独设置的方案，改为继承上层的方案；不会改动上层方案。"),
                    "恢复跟随",
                )
            };
            let (yes, no) = inline_confirm_row(ui, text, confirm_label, "保留当前设置", true);
            if yes {
                action = EditorAction::Restore;
            } else if no {
                ed.confirm_restore = false;
            }
            ui.add_space(6.0);
        }
        if ed.confirm_close {
            let (yes, no) = inline_confirm_row(
                ui,
                "有尚未保存的修改。放弃后这些修改会丢失，本层已有的设置保持不变。",
                "放弃修改并关闭",
                "继续编辑",
                true,
            );
            if yes {
                action = EditorAction::Close;
            } else if no {
                ed.confirm_close = false;
            }
            ui.add_space(6.0);
        }

        // ---------- 可滚动编辑区 ----------
        egui::ScrollArea::vertical()
            .id_salt("scheme_editor_scroll")
            .max_height(432.0)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                // 方案名称
                ui.label(RichText::new("方案名称").font(theme::medium(11.5)).color(theme::text2()));
                ui.add_space(3.0);
                let r = theme::input(
                    ui,
                    Id::new("scheme_name"),
                    &mut ed.draft.name,
                    "例如：登录（含延迟）",
                    ui.available_width().max(120.0),
                    false,
                    true,
                );
                if r.changed() {
                    ed.error = None;
                }
                ui.add_space(4.0);
                push_wrapped(
                    ui,
                    "名称只用于在摘要、确认弹窗与报告里辨认这个方案。",
                    theme::text3(),
                    11.0,
                );
                ui.add_space(10.0);

                // 步骤列表
                let mut remove_idx: Option<usize> = None;
                let mut move_up: Option<usize> = None;
                let mut move_down: Option<usize> = None;
                let mut kind_switch: Option<(usize, usize)> = None;
                let n_steps = ed.draft.steps.len();
                for i in 0..n_steps {
                    let mut step = ed.draft.steps[i].clone();
                    let mut cond = step.condition.clone();
                    ui.push_id(("scheme_step", i), |ui| {
                        egui::Frame::new()
                            .fill(theme::field_soft().gamma_multiply(0.45))
                            .corner_radius(CornerRadius::same(10))
                            .stroke(Stroke::new(1.0, theme::sep()))
                            .inner_margin(Margin::same(12))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.with_layout(Layout::top_down(Align::Min), |ui| {
                                    // 头行：序号 + 名称 + 排序/删除
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(format!("第 {} 步", i + 1))
                                                .font(theme::semibold(12.5))
                                                .color(theme::text()),
                                        );
                                        ui.add_space(4.0);
                                        let name_w = (ui.available_width() - 150.0).max(80.0);
                                        let r = theme::input(
                                            ui,
                                            Id::new(("scheme_step_name", i)),
                                            &mut step.name,
                                            "步骤名称（可选）",
                                            name_w,
                                            false,
                                            true,
                                        );
                                        if r.changed() {
                                            ed.error = None;
                                        }
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            ui.spacing_mut().item_spacing.x = 2.0;
                                            if theme::btn_enabled(ui, "删除", BtnKind::Ghost, n_steps > 1)
                                                .on_hover_text(if n_steps > 1 {
                                                    "删除这一步"
                                                } else {
                                                    "方案至少需要一步"
                                                })
                                                .clicked()
                                            {
                                                remove_idx = Some(i);
                                            }
                                            if theme::btn_enabled(
                                                ui,
                                                "下移",
                                                BtnKind::Ghost,
                                                i + 1 < n_steps,
                                            )
                                            .clicked()
                                            {
                                                move_down = Some(i);
                                            }
                                            if theme::btn_enabled(ui, "上移", BtnKind::Ghost, i > 0)
                                                .clicked()
                                            {
                                                move_up = Some(i);
                                            }
                                        });
                                    });
                                    ui.add_space(6.0);

                                    // 动作类型
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new("动作")
                                                .font(theme::medium(12.0))
                                                .color(theme::text2()),
                                        );
                                        let mut kind = step.action.kind_index();
                                        let opts = ["输入文本", "等待", "清空输入框"];
                                        if theme::segmented(ui, &opts, &mut kind) {
                                            kind_switch = Some((i, kind));
                                        }
                                    });
                                    ui.add_space(6.0);

                                    // 动作内容
                                    // 模板的「实际效果」需要同时读整个 action，先算好再进入可变借用
                                    let template_desc = match &step.action {
                                        StepAction::Template { .. } => {
                                            scheme::describe_action(&step.action)
                                        }
                                        _ => String::new(),
                                    };
                                    match &mut step.action {
                                        StepAction::Template { template } => {
                                            let r = theme::input(
                                                ui,
                                                Id::new(("scheme_tpl", i)),
                                                template,
                                                "要键入的文本与占位符，例如 {USERNAME}{TAB}{PASSWORD}{ENTER}",
                                                ui.available_width().max(120.0),
                                                false,
                                                true,
                                            );
                                            if r.changed() {
                                                ed.error = None;
                                            }
                                            ui.add_space(5.0);
                                            if !template_desc.is_empty() {
                                                push_wrapped(
                                                    ui,
                                                    &format!("按下后实际效果：{template_desc}"),
                                                    theme::text2(),
                                                    11.0,
                                                );
                                            }
                                            ui.add_space(4.0);
                                            ui.horizontal_wrapped(|ui| {
                                                ui.label(
                                                    RichText::new("插入：")
                                                        .font(theme::regular(10.5))
                                                        .color(theme::text3()),
                                                );
                                                for ph in [
                                                    "{USERNAME}",
                                                    "{PASSWORD}",
                                                    "{TAB}",
                                                    "{ENTER}",
                                                    "{DELAY 500}",
                                                ] {
                                                    if theme::btn(ui, ph, BtnKind::Ghost)
                                                        .on_hover_text("追加到输入文本末尾")
                                                        .clicked()
                                                    {
                                                        template.push_str(ph);
                                                        ed.error = None;
                                                    }
                                                }
                                            });
                                        }
                                        StepAction::Wait { ms } => {
                                            ui.horizontal(|ui| {
                                                let r = theme::input(
                                                    ui,
                                                    Id::new(("scheme_wait", i)),
                                                    ed.wait_texts
                                                        .get_mut(i)
                                                        .unwrap_or(&mut String::new()),
                                                    "毫秒，例如 500",
                                                    150.0,
                                                    false,
                                                    true,
                                                );
                                                if r.changed() {
                                                    let txt = ed
                                                        .wait_texts
                                                        .get(i)
                                                        .cloned()
                                                        .unwrap_or_default();
                                                    let (v, ok) = parse_wait_ms(&txt);
                                                    *ms = v;
                                                    if ok {
                                                        ed.error = None;
                                                    }
                                                }
                                                ui.label(
                                                    RichText::new("毫秒（0–30000）")
                                                        .font(theme::regular(11.0))
                                                        .color(theme::text3()),
                                                );
                                            });
                                            let txt = ed.wait_texts.get(i).cloned().unwrap_or_default();
                                            let (_, ok) = parse_wait_ms(&txt);
                                            if !ok {
                                                ui.add_space(4.0);
                                                ui.add(
                                                    egui::Label::new(
                                                        RichText::new(
                                                            "等待时长无效：请填 0–30000 之间的毫秒数，例如 500",
                                                        )
                                                        .font(theme::regular(11.0))
                                                        .color(theme::danger()),
                                                    )
                                                    .wrap(),
                                                );
                                            }
                                            ui.add_space(4.0);
                                            push_wrapped(
                                                ui,
                                                "等待期间仍然可以点「停止输入」或切走前台窗口来中止。",
                                                theme::text3(),
                                                11.0,
                                            );
                                        }
                                        StepAction::ClearField => {
                                            push_wrapped(
                                                ui,
                                                "清空当前输入框（全选后删除）。可用于先清掉目标窗口里已有的旧内容。",
                                                theme::text2(),
                                                11.5,
                                            );
                                        }
                                    }
                                    ui.add_space(8.0);
                                    ui.separator();
                                    ui.add_space(4.0);

                                    // 条件
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new("执行条件")
                                                .font(theme::medium(12.0))
                                                .color(theme::text2()),
                                        );
                                        let cur = cond.kind_label();
                                        egui::ComboBox::from_id_salt(("scheme_cond_kind", i))
                                            .width(176.0)
                                            .selected_text(
                                                RichText::new(cur)
                                                    .font(theme::regular(12.0))
                                                    .color(theme::text()),
                                            )
                                            .show_ui(ui, |ui| {
                                                for (k, label) in
                                                    Condition::KIND_LABELS.iter().enumerate()
                                                {
                                                    if ui
                                                        .selectable_label(
                                                            cond.kind_index() == k,
                                                            *label,
                                                        )
                                                        .clicked()
                                                        && cond.kind_index() != k
                                                    {
                                                        cond = Condition::with_kind(k, &cond);
                                                        ed.error = None;
                                                    }
                                                }
                                            });
                                    });
                                    ui.add_space(5.0);
                                    match &mut cond {
                                        Condition::Always => {}
                                        Condition::FieldNotEmpty { field } => {
                                            ui.horizontal(|ui| {
                                                ui.label(
                                                    RichText::new("字段")
                                                        .font(theme::medium(12.0))
                                                        .color(theme::text2()),
                                                );
                                                let cur_field = field.label();
                                                egui::ComboBox::from_id_salt(("scheme_cond_field", i))
                                                    .width(140.0)
                                                    .selected_text(
                                                        RichText::new(cur_field)
                                                            .font(theme::regular(12.0))
                                                            .color(theme::text()),
                                                    )
                                                    .show_ui(ui, |ui| {
                                                        for f in FieldRef::ALL {
                                                            if ui
                                                                .selectable_label(*field == f, f.label())
                                                                .clicked()
                                                            {
                                                                *field = f;
                                                                ed.error = None;
                                                            }
                                                        }
                                                    });
                                            });
                                        }
                                        c @ (Condition::TitleContains { .. }
                                        | Condition::TitleNotContains { .. }
                                        | Condition::UrlContains { .. }
                                        | Condition::TagContains { .. }) => {
                                            let hint = match c {
                                                Condition::TitleContains { .. } => {
                                                    "窗口标题里要包含的文字，例如 登录"
                                                }
                                                Condition::TitleNotContains { .. } => {
                                                    "窗口标题里不能包含的文字，例如 记事本"
                                                }
                                                Condition::UrlContains { .. } => {
                                                    "网址里要包含的文字，例如 example.com"
                                                }
                                                _ => "标签里要包含的文字，例如 工作",
                                            };
                                            let mut fallback_text = String::new();
                                            let text = c.text_mut().unwrap_or(&mut fallback_text);
                                            let r = theme::input(
                                                ui,
                                                Id::new(("scheme_cond_text", i)),
                                                text,
                                                hint,
                                                ui.available_width().max(120.0),
                                                false,
                                                true,
                                            );
                                            if r.changed() {
                                                ed.error = None;
                                            }
                                        }
                                    }
                                    ui.add_space(4.0);
                                    let cond_line = cond.text();
                                    if !cond.is_always() {
                                        ui.horizontal(|ui| {
                                            let (r, _) = ui.allocate_exact_size(
                                                vec2(13.0, 13.0),
                                                Sense::hover(),
                                            );
                                            theme::draw_icon(
                                                ui.painter(),
                                                Icon::Info,
                                                r.center(),
                                                12.0,
                                                theme::text3(),
                                            );
                                            ui.add_space(1.0);
                                            push_wrapped(ui, &cond_line, theme::text3(), 11.0);
                                        });
                                        ui.add_space(2.0);
                                        push_wrapped(
                                            ui,
                                            "条件不满足时只跳过这一步，后面的步骤继续执行。",
                                            theme::text3(),
                                            11.0,
                                        );
                                    } else {
                                        push_wrapped(
                                            ui,
                                            "总是执行。也可以改成按窗口标题、网址、标签或字段是否为空来决定是否跳过这一步。",
                                            theme::text3(),
                                            11.0,
                                        );
                                    }
                                    step.condition = cond;
                                });
                            });
                    });
                    ed.draft.steps[i] = step;
                    ui.add_space(8.0);
                }

                if let Some(idx) = remove_idx {
                    ed.draft.steps.remove(idx);
                    ed.wait_texts.remove(idx);
                    ed.error = None;
                } else if let Some(idx) = move_up {
                    ed.draft.steps.swap(idx, idx - 1);
                    ed.wait_texts.swap(idx, idx - 1);
                    ed.error = None;
                } else if let Some(idx) = move_down {
                    ed.draft.steps.swap(idx, idx + 1);
                    ed.wait_texts.swap(idx, idx + 1);
                    ed.error = None;
                } else if let Some((idx, kind)) = kind_switch {
                    let old = ed.draft.steps[idx].action.clone();
                    ed.draft.steps[idx].action = switch_action(kind, &old);
                    ed.wait_texts[idx] = match &ed.draft.steps[idx].action {
                        StepAction::Wait { ms } => wait_text_of(*ms),
                        _ => String::new(),
                    };
                    ed.error = None;
                }

                // 添加步骤
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new("添加步骤：")
                            .font(theme::medium(11.5))
                            .color(theme::text2()),
                    );
                    let full = ed.draft.steps.len() >= scheme::MAX_STEPS;
                    if theme::btn_enabled(ui, "＋ 输入文本", BtnKind::Secondary, !full).clicked() {
                        ed.draft.steps.push(Step {
                            name: String::new(),
                            action: StepAction::Template {
                                template: String::new(),
                            },
                            condition: Condition::Always,
                        });
                        ed.wait_texts.push(String::new());
                        ed.error = None;
                    }
                    if theme::btn_enabled(ui, "＋ 等待", BtnKind::Secondary, !full).clicked() {
                        ed.draft.steps.push(Step {
                            name: String::new(),
                            action: StepAction::Wait { ms: 500 },
                            condition: Condition::Always,
                        });
                        ed.wait_texts.push(wait_text_of(500));
                        ed.error = None;
                    }
                    if theme::btn_enabled(ui, "＋ 清空输入框", BtnKind::Secondary, !full).clicked() {
                        ed.draft.steps.push(Step {
                            name: String::new(),
                            action: StepAction::ClearField,
                            condition: Condition::Always,
                        });
                        ed.wait_texts.push(String::new());
                        ed.error = None;
                    }
                });
                if ed.draft.steps.len() >= scheme::MAX_STEPS {
                    ui.add_space(3.0);
                    push_wrapped(
                        ui,
                        &format!("已达到 {} 步上限。", scheme::MAX_STEPS),
                        theme::text3(),
                        11.0,
                    );
                }
                ui.add_space(10.0);

                // 预览
                ui.label(
                    RichText::new("预览")
                        .font(theme::semibold(12.5))
                        .color(theme::text()),
                );
                ui.add_space(4.0);
                egui::Frame::new()
                    .fill(theme::field_soft())
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(12, 9))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        push_wrapped(
                            ui,
                            &format!(
                                "{} · {}",
                                ed.draft.name.trim(),
                                scheme::scheme_summary_line(&ed.draft)
                            ),
                            theme::text2(),
                            11.5,
                        );
                        ui.add_space(4.0);
                        let lines = scheme::preview_lines(&ed.draft);
                        for line in &lines {
                            push_wrapped(ui, line, theme::text(), 12.0);
                        }
                        if lines.is_empty() {
                            push_wrapped(ui, "（还没有步骤）", theme::text3(), 12.0);
                        }
                    });
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    if theme::btn(ui, "方案怎么用？", BtnKind::Link).clicked() {
                        action = EditorAction::Help;
                    }
                    if ed.editing {
                        if theme::btn(ui, "恢复跟随上层…", BtnKind::Ghost).clicked() {
                            ed.confirm_restore = true;
                        }
                    }
                });
            });
        ui.add_space(8.0);

        // ---------- 底部按钮 ----------
        theme::modal_actions(ui, |ui| {
            if theme::btn(ui, "取消", BtnKind::Secondary).clicked() {
                want_cancel = true;
            }
            if theme::btn_ex(ui, "保存方案", BtnKind::Primary, None, Some(Icon::Check), true)
                .clicked()
            {
                want_save = true;
            }
        });
    });

    // ---------- 键盘 ----------
    let esc = ctx.input(|i| i.key_pressed(egui::Key::Escape));
    if esc {
        if ed.confirm_close {
            ed.confirm_close = false;
        } else if ed.confirm_restore {
            ed.confirm_restore = false;
        } else if ed.is_dirty() {
            ed.confirm_close = true;
        } else {
            action = EditorAction::Close;
        }
    }

    // ---------- 按钮语义 ----------
    if want_save {
        match validate_editor(ed) {
            Ok(scheme) => {
                action = EditorAction::Save(scheme);
            }
            Err(e) => {
                ed.error = Some(e);
            }
        }
    } else if want_cancel {
        if ed.is_dirty() {
            ed.confirm_close = true;
        } else {
            action = EditorAction::Close;
        }
    }

    action
}

/// 切换步骤动作类型，尽量保留用户已填内容。
fn switch_action(kind: usize, old: &StepAction) -> StepAction {
    match kind {
        1 => match old {
            StepAction::Wait { ms } => StepAction::Wait { ms: *ms },
            _ => StepAction::Wait { ms: 500 },
        },
        2 => StepAction::ClearField,
        _ => match old {
            StepAction::Template { template } => StepAction::Template {
                template: template.clone(),
            },
            _ => StepAction::Template {
                template: String::new(),
            },
        },
    }
}

/// 把编辑器内容整理成可保存的方案并做静态校验。
pub fn validate_editor(ed: &mut SchemeEditor) -> Result<Scheme, SchemeError> {
    // 同步等待输入框（非法文本 → 明确错误）
    let n = ed.draft.steps.len();
    for i in 0..n {
        if let StepAction::Wait { ms } = &mut ed.draft.steps[i].action {
            let txt = ed.wait_texts.get(i).cloned().unwrap_or_default();
            let (v, ok) = parse_wait_ms(&txt);
            if !ok {
                return Err(SchemeError::at(
                    i + 1,
                    ed.draft.steps[i].display_name(),
                    "等待时长无效",
                    "请填 0–30000 之间的毫秒数，例如 500",
                ));
            }
            *ms = v;
        }
    }
    ed.draft.name = ed.draft.name.trim().to_string();
    scheme::validate(&ed.draft)?;
    Ok(ed.draft.clone())
}

// ===================== 条目编辑区的「自动输入」卡片 =====================

/// 条目卡片上用户触发的动作。
#[derive(Debug, Clone, Default)]
pub struct EntryCardAct {
    /// 打开编辑器（目标可能不是本条目：例如修复出错的上级分组方案）
    pub edit_target: Option<SchemeTarget>,
    /// 请求「恢复跟随」
    pub restore: bool,
    /// 打开帮助
    pub help: bool,
    /// 卡片里的按钮文字（供调用方无需再判断）
    pub edit_label: &'static str,
    pub following: bool,
}

/// 条目编辑区卡片：显示当前生效方案，并提供编辑 / 单独设置 / 恢复跟随 / 帮助入口。
/// 返回 `(动作, 开关是否被切换)`。
pub fn entry_scheme_card(
    ui: &mut Ui,
    entry_id: EntryId,
    eff: &EffectiveScheme,
    enabled: &mut bool,
) -> (EntryCardAct, bool) {
    let mut act = EntryCardAct::default();
    let mut toggled = false;
    theme::card_frame().show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.with_layout(Layout::top_down(Align::Min), |ui| {
            ui.label(
                RichText::new("自动输入（Auto-Type）")
                    .font(theme::semibold(13.0))
                    .color(theme::text()),
            );
            ui.add_space(8.0);
            if theme::toggle_row(
                ui,
                enabled,
                "允许此条目自动输入",
                "关闭后，热键匹配与「自动输入」都会跳过此条目",
            ) {
                toggled = true;
            }
            ui.add_space(8.0);

            // 当前生效
            let (fg, bg) = pill_colors(eff);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(eff.scheme.name.trim())
                        .font(theme::semibold(12.5))
                        .color(theme::text()),
                );
                pill(ui, eff.state_label(), fg, bg);
            });
            ui.add_space(3.0);
            push_wrapped(ui, &eff.source_sentence(), theme::text2(), 11.5);
            ui.add_space(2.0);
            let summary = match &eff.error {
                Some(_) => format!("{} 步（方案有误，暂时无法执行）", eff.scheme.steps.len()),
                None => scheme::scheme_summary_line(&eff.scheme),
            };
            push_wrapped(ui, &summary, theme::text3(), 11.0);
            ui.add_space(5.0);

            if let Some(err) = &eff.error {
                theme::error_banner(ui, &format!("当前生效方案有误：{err}"));
                ui.add_space(5.0);
            }

            // 预览（前几行）
            if eff.error.is_none() {
                let lines = scheme::preview_lines(&eff.scheme);
                egui::Frame::new()
                    .fill(theme::field_soft())
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(12, 8))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        for line in lines.iter().take(SUMMARY_MAX_LINES) {
                            push_wrapped(ui, line, theme::text(), 11.5);
                        }
                        if lines.len() > SUMMARY_MAX_LINES {
                            push_wrapped(
                                ui,
                                &format!("…还有 {} 步，打开编辑器可看完整方案", lines.len() - SUMMARY_MAX_LINES),
                                theme::text3(),
                                11.0,
                            );
                        }
                    });
                ui.add_space(6.0);
            }

            // 旧版/窗口关联说明
            if eff.legacy && matches!(eff.source, SchemeSource::Entry { .. }) {
                push_wrapped(
                    ui,
                    "这是旧版「自定义序列」，目前仍然生效；点「编辑方案…」保存后会转成新方案。",
                    theme::text2(),
                    11.0,
                );
                ui.add_space(4.0);
            } else if matches!(eff.source, SchemeSource::Association { .. }) {
                push_wrapped(
                    ui,
                    "这个窗口关联里的专属序列比条目方案更优先；改条目方案不会影响它。",
                    theme::text2(),
                    11.0,
                );
                ui.add_space(4.0);
            }

            // 入口与归属文字
            let own = !eff.is_following() && !matches!(eff.source, SchemeSource::Association { .. });
            let has_error = eff.error.is_some();
            let fix_target: Option<SchemeTarget> = if has_error {
                match &eff.source {
                    SchemeSource::Entry { entry_id } => Some(SchemeTarget::Entry(*entry_id)),
                    SchemeSource::Group { group_id, .. } => Some(SchemeTarget::Group(*group_id)),
                    SchemeSource::Global { group_id } => Some(SchemeTarget::Group(*group_id)),
                    _ => None,
                }
            } else {
                None
            };
            let edit_label: &'static str = if fix_target.is_some() {
                "修复方案…"
            } else if own {
                "编辑方案…"
            } else {
                "单独设置…"
            };
            match &eff.source {
                SchemeSource::Entry { .. } => {
                    act.following = false;
                }
                SchemeSource::Association { .. } => {
                    act.following = false;
                }
                SchemeSource::Group { .. } | SchemeSource::Global { .. } => {
                    act.following = true;
                }
                SchemeSource::Builtin => {
                    act.following = true;
                }
            }
            if matches!(eff.source, SchemeSource::Association { .. }) {
                act.edit_label = "编辑条目方案…";
            } else {
                act.edit_label = edit_label;
            }
            let shown_label = act.edit_label;
            ui.horizontal_wrapped(|ui| {
                if theme::btn(ui, shown_label, BtnKind::Secondary).clicked() {
                    act.edit_target = Some(fix_target.unwrap_or(SchemeTarget::Entry(entry_id)));
                }
                if own && theme::btn(ui, "恢复跟随…", BtnKind::Ghost).clicked() {
                    act.restore = true;
                }
                if theme::btn(ui, "方案怎么用？", BtnKind::Link).clicked() {
                    act.help = true;
                }
            });
            ui.add_space(2.0);
            let hint = if eff.is_following() {
                "想改这一层（分组 / 全局）的方案，可在侧栏右键分组或到「设置 → Auto-Type → 全局方案」编辑；改上层会影响所有跟随的条目。"
            } else {
                "方案保存在数据库里，随 KDBX 一起加密与同步。"
            };
            push_wrapped(ui, hint, theme::text3(), 11.0);
        });
    });
    (act, toggled)
}

// ===================== 设置 → 全局方案 =====================

/// 设置面板里的全局方案区块动作。
#[derive(Debug, Clone, Copy, Default)]
pub struct GlobalSchemeAct {
    pub edit: bool,
    pub restore: bool,
    pub help: bool,
}

/// 设置面板中的「全局方案（根分组）」区块。
pub fn global_scheme_section(ui: &mut Ui, db: &Database) -> GlobalSchemeAct {
    let mut act = GlobalSchemeAct::default();
    let root = db.root().id();
    let eff = kdbx::effective_group_scheme(db, root).unwrap_or_else(EffectiveScheme::builtin);
    let own = match group_own_layer(db, root) {
        Some(OwnLayer::Scheme(_)) | Some(OwnLayer::Legacy(_)) | Some(OwnLayer::Broken) => true,
        _ => false,
    };
    let imp = kdbx::global_scheme_impact(db);

    ui.add_space(10.0);
    ui.label(
        RichText::new("全局方案（根分组）")
            .font(theme::semibold(12.5))
            .color(theme::text()),
    );
    ui.add_space(3.0);
    push_wrapped(
        ui,
        "所有未在条目或分组上单独设置的条目都会跟随这里的方案；它也决定新分组的默认继承。",
        theme::text3(),
        11.0,
    );
    ui.add_space(6.0);
    egui::Frame::new()
        .fill(theme::field_soft())
        .corner_radius(CornerRadius::same(9))
        .stroke(Stroke::new(1.0, theme::sep()))
        .inner_margin(Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let (fg, bg) = pill_colors(&eff);
            ui.horizontal_wrapped(|ui| {
                ui.label(
                    RichText::new(eff.scheme.name.trim())
                        .font(theme::semibold(12.5))
                        .color(theme::text()),
                );
                pill(ui, eff.state_label(), fg, bg);
                pill(ui, &eff.source_label(), theme::text2(), theme::subtle_surface());
            });
            ui.add_space(3.0);
            let desc = if eff.is_builtin() {
                "内置默认方案：用户名 → Tab → 密码 → Enter".to_string()
            } else if eff.legacy {
                "来自旧版全局序列；编辑并保存后会转成新方案格式。".to_string()
            } else {
                format!(
                    "共 {} 步 · {}",
                    eff.scheme.steps.len(),
                    scheme::scheme_summary_line(&eff.scheme)
                )
            };
            push_wrapped(ui, &desc, theme::text2(), 11.5);
            if let Some(err) = &eff.error {
                ui.add_space(4.0);
                theme::error_banner(ui, &format!("全局方案有误：{err}"));
            } else {
                ui.add_space(4.0);
                let lines = scheme::preview_lines(&eff.scheme);
                for line in lines.iter().take(3) {
                    push_wrapped(ui, line, theme::text(), 11.0);
                }
                if lines.len() > 3 {
                    push_wrapped(
                        ui,
                        &format!("…还有 {} 步", lines.len() - 3),
                        theme::text3(),
                        11.0,
                    );
                }
            }
            ui.add_space(4.0);
            push_wrapped(ui, &imp.sentence("全局设置"), theme::text3(), 11.0);
            ui.add_space(7.0);
            ui.horizontal_wrapped(|ui| {
                let edit_label = if own { "编辑全局方案…" } else { "单独设置全局方案…" };
                if theme::btn(ui, edit_label, BtnKind::Secondary).clicked() {
                    act.edit = true;
                }
                if own && theme::btn(ui, "恢复默认…", BtnKind::Ghost).clicked() {
                    act.restore = true;
                }
                if theme::btn(ui, "方案怎么用？", BtnKind::Link).clicked() {
                    act.help = true;
                }
            });
        });
    act
}

// ===================== 进度 / 报告横幅 =====================

/// 在工作区顶部绘制进度卡与报告卡（如存在）。返回本帧用户对它们的操作。
pub fn at_banners(
    ui: &mut Ui,
    progress: &mut Option<AtProgress>,
    report: &mut Option<AtReport>,
) -> BannerAction {
    let mut act = BannerAction::default();

    if let Some(p) = progress.as_mut() {
        let width = ui.available_width().max(200.0);
        let mut clicked_stop = false;
        egui::Frame::new()
            .fill(theme::accent_soft())
            .corner_radius(CornerRadius::same(10))
            .stroke(Stroke::new(1.0, theme::accent_tint(70)))
            .inner_margin(Margin::symmetric(14, 11))
            .show(ui, |ui| {
                ui.set_width(width - 28.0);
                ui.horizontal(|ui| {
                    ui.add(egui::Spinner::new().size(16.0));
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("正在自动输入")
                            .font(theme::semibold(12.5))
                            .color(theme::text()),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if p.stopping {
                            let _ = theme::btn_enabled(ui, "正在停止…", BtnKind::DangerSoft, false);
                        } else if theme::btn(ui, "停止输入", BtnKind::DangerSoft).clicked() {
                            clicked_stop = true;
                        }
                    });
                });
                ui.add_space(2.0);
                push_wrapped(
                    ui,
                    &format!(
                        "条目「{}」 → 目标窗口「{}」",
                        truncate_chars(&p.entry_title, 26),
                        truncate_chars(&p.window_title, 34)
                    ),
                    theme::text2(),
                    11.5,
                );
                ui.add_space(6.0);
                // 进度条
                let (rect, _) = ui.allocate_exact_size(vec2(width - 28.0, 5.0), Sense::hover());
                ui.painter().rect_filled(rect, CornerRadius::same(3), theme::accent_tint(55));
                let frac = p.fraction();
                if frac > 0.0 {
                    let done = egui::Rect::from_min_size(
                        rect.min,
                        vec2(rect.width() * frac, rect.height()),
                    );
                    ui.painter().rect_filled(done, CornerRadius::same(3), theme::accent());
                }
                ui.add_space(5.0);
                let status = p.status_line();
                push_wrapped(ui, &status, theme::text(), 11.5);
                if !p.skipped.is_empty() {
                    ui.add_space(2.0);
                    push_wrapped(
                        ui,
                        &format!("{} 的条件不满足，将跳过", step_refs(&p.skipped)),
                        theme::text2(),
                        11.0,
                    );
                }
                ui.add_space(2.0);
                push_wrapped(
                    ui,
                    "切走目标窗口会立刻停止；也可以点右上角「停止输入」。",
                    theme::text3(),
                    11.0,
                );
            });
        if clicked_stop {
            p.stopping = true;
            act.stop = true;
        }
        ui.add_space(8.0);
    }

    if let Some(r) = report.as_ref() {
        let width = ui.available_width().max(200.0);
        let (icon, tone, soft) = r.tone();
        let mut clicked = false;
        egui::Frame::new()
            .fill(soft)
            .corner_radius(CornerRadius::same(10))
            .stroke(Stroke::new(1.0, tone.gamma_multiply(0.8)))
            .inner_margin(Margin::symmetric(14, 11))
            .show(ui, |ui| {
                ui.set_width(width - 28.0);
                ui.horizontal(|ui| {
                    let (ir, _) = ui.allocate_exact_size(vec2(20.0, 20.0), Sense::hover());
                    theme::draw_icon(ui.painter(), icon, ir.center(), 18.0, tone);
                    ui.add_space(3.0);
                    ui.label(
                        RichText::new(r.title())
                            .font(theme::semibold(13.0))
                            .color(theme::text()),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if theme::btn(ui, "知道了", BtnKind::Secondary).clicked() {
                            clicked = true;
                        }
                    });
                });
                ui.add_space(2.0);
                push_wrapped(ui, &r.target_line(), theme::text2(), 11.5);
                ui.add_space(4.0);
                for line in r.details() {
                    push_wrapped(ui, &line, theme::text(), 12.0);
                }
            });
        if clicked {
            act.dismiss = true;
        }
        ui.add_space(8.0);
    }

    act
}

// ===================== 测试 =====================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wait_text_parsing() {
        assert_eq!(parse_wait_ms("500"), (500, true));
        assert_eq!(parse_wait_ms(" 0 "), (0, true));
        assert_eq!(parse_wait_ms("30000"), (30_000, true));
        assert_eq!(parse_wait_ms("30001").1, false);
        assert_eq!(parse_wait_ms("").1, false);
        assert_eq!(parse_wait_ms("abc").1, false);
        assert_eq!(parse_wait_ms("-5").1, false);
    }

    #[test]
    fn switch_action_keeps_template() {
        let tpl = StepAction::Template {
            template: "{USERNAME}".into(),
        };
        match switch_action(1, &tpl) {
            StepAction::Wait { ms } => assert_eq!(ms, 500),
            _ => panic!("expected wait"),
        }
        match switch_action(0, &StepAction::Wait { ms: 900 }) {
            StepAction::Template { template } => assert!(template.is_empty()),
            _ => panic!("expected template"),
        }
        match switch_action(0, &tpl) {
            StepAction::Template { template } => assert_eq!(template, "{USERNAME}"),
            _ => panic!("expected template"),
        }
        assert!(matches!(
            switch_action(2, &tpl),
            StepAction::ClearField
        ));
    }

    #[test]
    fn report_success_details() {
        let r = AtReport::success(
            "GitHub",
            "Sign in · GitHub",
            2,
            3,
            vec![3],
            vec!["#3 提交：窗口标题包含「验证码」".into()],
            1234,
        );
        assert_eq!(r.title(), "自动输入完成");
        let d = r.details();
        assert!(d[0].contains("已执行 2 / 3 步"));
        assert!(d[0].contains("跳过 第 3 步"));
        assert!(d[0].contains("用时 1.2 秒"));
        assert!(d.iter().any(|x| x.starts_with("跳过 · #3")));
    }

    #[test]
    fn report_stopped_details() {
        let r = AtReport::stopped(
            "GitHub",
            "Sign in",
            2,
            3,
            "输入密码",
            StopReason::FocusLost,
            true,
        );
        assert_eq!(r.title(), "已停止自动输入");
        let d = r.details();
        assert!(d.iter().any(|x| x.contains("前台窗口已切换")));
        assert!(d.iter().any(|x| x.contains("停在：第 2 / 3 步「输入密码」")));
        assert!(d.iter().any(|x| x.contains("可能已输入部分内容")));

        let r0 = AtReport::stopped("A", "B", 0, 2, "", StopReason::User, false);
        assert!(r0.details().iter().any(|x| x.contains("尚未开始输入")));
    }

    #[test]
    fn report_failed_and_nothing() {
        let r = AtReport::failed(
            "GitHub",
            "Sign in",
            0,
            2,
            "",
            "目标窗口未能回到前台，已取消自动输入",
            "请切回目标窗口后重试",
        );
        assert_eq!(r.title(), "自动输入失败");
        let d = r.details();
        assert!(d.iter().any(|x| x.contains("目标窗口未能回到前台")));
        assert!(d.iter().any(|x| x.contains("建议：请切回目标窗口后重试")));

        let r2 = AtReport::nothing("A", "B", 2, vec![1, 2], vec!["#1 x".into()]);
        assert_eq!(r2.title(), "没有可执行的步骤");
        assert!(r2.details()[0].contains("未输入任何内容"));
    }

    #[test]
    fn progress_fraction_and_status() {
        let mut p = AtProgress::new("A", "B", 4, vec![2], vec![]);
        assert_eq!(p.fraction(), 0.0);
        assert!(p.status_line().contains("准备中"));
        p.current_step = 2;
        p.current_name = "输入密码".into();
        assert!(p.status_line().contains("第 2 / 4 步「输入密码」"));
        p.completed = 1;
        assert!((p.fraction() - 0.25).abs() < 1e-6);
        p.stopping = true;
        assert!(p.status_line().contains("停止"));
    }

    #[test]
    fn help_mentions_core_placeholders() {
        let all: String = help_sections()
            .into_iter()
            .flat_map(|(t, ps)| {
                let mut v: Vec<String> = vec![t.to_string()];
                v.extend(ps.into_iter().map(|(p, _)| p.to_string()));
                v
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(all.contains("{USERNAME}"));
        assert!(all.contains("{PASSWORD}"));
        assert!(all.contains("{TAB}"));
        assert!(all.contains("{DELAY 500}"));
        assert!(all.contains("继承顺序"));
        assert!(all.contains("恢复跟随"));
        // 帮助必须如实说明：执行开始时编译一次，运行中改 / 恢复方案只影响下一次输入。
        assert!(all.contains("不会改变正在进行的这一次"));
        assert!(!all.contains("先让当前输入结束"));
    }

    /// 解析一帧输出：收集所有文字（内容、屏幕矩形、裁剪矩形）与所有矩形。
    fn collect_frame(
        shapes: &[egui::epaint::ClippedShape],
    ) -> (
        Vec<(String, egui::Rect, egui::Rect)>,
        Vec<egui::epaint::RectShape>,
    ) {
        fn walk_text(
            shape: &egui::Shape,
            clip: egui::Rect,
            out: &mut Vec<(String, egui::Rect, egui::Rect)>,
        ) {
            match shape {
                egui::Shape::Text(t) => out.push((
                    t.galley.text().to_owned(),
                    egui::Rect::from_min_size(t.pos, t.galley.size()),
                    clip,
                )),
                egui::Shape::Vec(v) => {
                    for s in v {
                        walk_text(s, clip, out);
                    }
                }
                _ => {}
            }
        }
        fn walk_rect(shape: &egui::Shape, out: &mut Vec<egui::epaint::RectShape>) {
            match shape {
                egui::Shape::Rect(r) => out.push(r.clone()),
                egui::Shape::Vec(v) => {
                    for s in v {
                        walk_rect(s, out);
                    }
                }
                _ => {}
            }
        }

        let mut texts = Vec::new();
        let mut rects = Vec::new();
        for clipped in shapes {
            walk_text(&clipped.shape, clipped.clip_rect, &mut texts);
            walk_rect(&clipped.shape, &mut rects);
        }
        (texts, rects)
    }

    /// 无头渲染「方案怎么用？」帮助弹窗到布局稳定，返回（文字，矩形）。
    ///
    /// Area 首帧只是 sizing pass（还不知道卡片实际尺寸）；第二帧按首帧记录的尺寸
    /// 排版、重新测量；第三帧起位置才稳定。另外 Area 默认有 0.2s 淡入，所以每帧把
    /// 时间往前推 1 秒，让最后一帧完全显示（不透明）。
    fn render_help_modal_frame() -> (
        Vec<(String, egui::Rect, egui::Rect)>,
        Vec<egui::epaint::RectShape>,
    ) {
        theme::set_dark_mode(false);
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, vec2(1180.0, 760.0));
        let mut last = None;
        for frame in 0..5 {
            let input = egui::RawInput {
                screen_rect: Some(screen),
                time: Some(frame as f64),
                ..Default::default()
            };
            let out = ctx.run_pass(input, |ctx| {
                let _ = scheme_help_modal(ctx);
            });
            let collected = collect_frame(&out.shapes);
            out.drop_without_applying_deltas();
            last = Some(collected);
        }
        last.expect("至少渲染一帧")
    }

    #[test]
    fn scheme_help_modal_shows_body_above_bottom_button() {
        let (texts, rects) = render_help_modal_frame();
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, vec2(1180.0, 760.0));

        // 卡片：宽 580 + 左右内边距 22*2 + 2*1 描边 = 626，高度受滚动区上限约束，不会撑满整屏。
        let card = rects
            .iter()
            .filter(|r| r.blur_width == 0.0 && r.fill == theme::card() && r.rect.height() > 150.0)
            .max_by(|a, b| a.rect.area().total_cmp(&b.rect.area()))
            .expect("帮助弹窗应画出卡片");
        let card_rect = card.rect;
        assert!(
            screen.contains_rect(card_rect),
            "卡片应完整落在窗口内：{card_rect:?}"
        );
        assert!(
            (card_rect.center().x - screen.center().x).abs() < 1.5
                && (card_rect.center().y - screen.center().y).abs() < 1.5,
            "卡片应屏幕居中：{card_rect:?}"
        );
        assert!(
            card_rect.height() < 720.0,
            "卡片不应被撑满整屏：height={}",
            card_rect.height()
        );
        assert!(
            (card_rect.width() - 626.0).abs() <= 2.0,
            "卡片宽度应为 580 + 2*22 + 2：width={}",
            card_rect.width()
        );

        // 正文首节标题与首段都应画出、且在卡片内可见（有非零可见面积）。
        let find_text = |needle: &str| -> Option<(String, egui::Rect, egui::Rect)> {
            texts
                .iter()
                .find(|(text, _, _)| text.contains(needle))
                .cloned()
        };
        let heading = find_text("方案是什么").expect("应画出首节标题");
        let first_para = find_text("一个自动输入方案由若干").expect("应画出首段正文");
        assert!(
            heading.1.intersect(heading.2).area() > 0.0,
            "首节标题应在滚动区裁剪范围内可见：{:?} / clip {:?}",
            heading.1,
            heading.2
        );
        assert!(
            first_para.1.intersect(first_para.2).area() > 0.0,
            "首段正文应在滚动区裁剪范围内可见：{:?} / clip {:?}",
            first_para.1,
            first_para.2
        );
        assert!(
            card_rect.contains_rect(heading.1) && card_rect.contains_rect(first_para.1),
            "标题与正文都应落在卡片内"
        );

        // 按钮文字与按钮矩形：位于正文下方、贴卡片底部并右对齐。
        let button_text = find_text("知道了").expect("应画出「知道了」按钮文字");
        assert!(
            card_rect.contains_rect(button_text.1) && screen.contains_rect(button_text.1),
            "按钮文字应在卡片与窗口内：{:?}",
            button_text.1
        );
        let button_rect = rects
            .iter()
            .filter(|r| {
                r.blur_width == 0.0
                    && r.rect.height() >= 28.0
                    && r.rect.height() <= 34.0
                    && r.rect.width() < 200.0
                    && r.rect.contains(button_text.1.center())
            })
            .max_by(|a, b| a.rect.area().total_cmp(&b.rect.area()))
            .expect("应画出「知道了」按钮底");
        let btn = button_rect.rect;
        assert!(
            (card_rect.bottom() - btn.bottom() - 22.0).abs() <= 2.0,
            "按钮底边应贴卡片底部内边距：btn={btn:?} card={card_rect:?}"
        );
        assert!(
            (card_rect.right() - btn.right() - 22.0).abs() <= 2.0,
            "按钮应右对齐到卡片内边距：btn={btn:?} card={card_rect:?}"
        );
        assert!(
            btn.width() >= 36.0 && btn.height() >= 28.0,
            "按钮尺寸不应塌陷：{btn:?}"
        );
        assert!(
            first_para.1.bottom() < btn.top() && heading.1.bottom() < btn.top(),
            "正文与标题应排在按钮上方：para={:?} heading={:?} btn={btn:?}",
            first_para.1,
            heading.1
        );
        assert!(
            btn.top() - card_rect.top() > 300.0,
            "按钮应在卡片底部而不是垂直中部：btn={btn:?} card={card_rect:?}"
        );
        // 至少前几节的正文都应有可见内容（不只是标题），证明滚动区确实画出了正文。
        let visible_bodies = texts
            .iter()
            .filter(|(t, r, clip)| {
                !t.is_empty()
                    && t != HELP_TITLE
                    && !t.eq("知道了")
                    && r.intersect(*clip).area() > 0.0
                    && card_rect.contains_rect(*r)
            })
            .count();
        assert!(
            visible_bodies >= 6,
            "应能看到多段帮助正文，实际可见文字块 {visible_bodies}"
        );
    }

    #[test]
    fn modal_actions_takes_only_one_row() {
        // 回归：egui 0.38 的 with_layout(right_to_left, Center) 会把子 Ui 撑到父 Ui 的全部
        // 剩余高度；modal_actions 必须只占一行按钮高度（约 38px），否则会把它后面的内容
        // 挤出卡片（帮助弹窗空白、按钮跑到垂直中央的直接原因）。
        theme::set_dark_mode(false);
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                vec2(1180.0, 760.0),
            )),
            ..Default::default()
        };
        let mut after_body = 0.0f32;
        let mut actions_height = 0.0f32;
        let mut ran = false;
        let out = ctx.run_ui(input, |ui| {
            ui.set_width(400.0);
            let y0 = ui.cursor().top();
            ui.label("上方正文");
            let y1 = ui.cursor().top();
            theme::modal_actions(ui, |ui| {
                theme::btn(ui, "知道了", BtnKind::Primary);
            });
            let y2 = ui.cursor().top();
            after_body = y1 - y0;
            actions_height = y2 - y1;
            ran = true;
        });
        out.drop_without_applying_deltas();
        assert!(ran, "应至少运行一帧");
        assert!(
            after_body > 0.0 && after_body < 40.0,
            "正文行高应正常：{after_body}"
        );
        assert!(
            actions_height > 20.0 && actions_height < 80.0,
            "按钮行只应占一行高度，不应吞掉剩余空间：{actions_height}"
        );
    }
}
