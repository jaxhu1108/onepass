# 来源笔记：Apple 交互设计 skill

> 调研与抓取日期：2026-12-26（Asia/Shanghai）。正文 SKILL.md 中的原则均为对下列 Apple 官方一手页面的转述与归纳，不是原文摘录。
> 抓取方式：HIG 网页为 JS 渲染，直接抓 HTML 得不到正文；官方提供 `.md` 版本，以下 HIG 链接均在 URL 后加 `.md` 抓取全文（例：`https://developer.apple.com/design/human-interface-guidelines/feedback.md`）。HTTP 200。
> 页面标注版权年份为 2026（Apple Inc.），正文会随 Apple 更新而变；重要决策请回查原页。

## 一、一手来源（已抓取正文）

### 1. HIG · Design principles（2026-06-08 重新发布）

- URL: https://developer.apple.com/design/human-interface-guidelines/design-principles
- 抓取：HTTP 200，含完整 8 条原则；Change log 写明 `June 8, 2026 | Reintroduced design principles.`
- 8 条原则官方名及副标题：
  - **Purpose** — Make something meaningful：Create value；Keep focused；Find new ways to solve the problem。
  - **Agency** — Let people do things their own way：Stay out of the way；Give people the freedom to explore；Help people recover from mistakes。
  - **Responsibility** — Act in people's best interest：Be fully transparent about what your product does and why；Keep people's information safe。
  - **Familiarity** — Build on what people know：Use concepts people know；Keep visuals and interactions consistent；Provide clear feedback。
  - **Flexibility** — Adapt to diverse contexts and needs：Design for everyone；Preserve a person's context；Consider a variety of input methods；Approach every platform with intention。
  - **Simplicity** — Be clear and direct：Include just what's necessary；Be concise；Establish hierarchy。
  - **Craft** — Care about every detail：Quality sets the tone；Experiment and iterate；Maintain your craft。
  - **Delight** — Make it human：Identify the emotion you want to inspire；Create defining moments；Don't mistake delight for decoration；Consider the whole。
- 关键表述：最成功的设计基于对人如何思考、感受、互动的深刻理解；没有能保证完美方案的公式或正确组合，原则之间会互相拉扯，需要判断；Simplicity ≠ minimalism；Delight 不等于装饰。
- SKILL.md 的 §1 表格、八条原则及其「为什么」主要依据此页。

### 2. WWDC26 Session 250 · Principles of great design（2026-06-08）

- URL: https://developer.apple.com/videos/play/wwdc2026/250/
- 抓取：HTTP 200，但正文转录在 Responsibility 段中被截断；**Purpose、Agency 完整，Responsibility 仅开头**；Familiarity / Flexibility / Simplicity / Craft / Delight 的讲稿未拿到（其内容以 HIG Design principles 页为准）。
- 讲者：Linda、Doug（Apple Design Evangelists）。章节时间：Intro 0:00 / Purpose 1:08 / Agency 1:52 / Responsibility 3:38 / Familiarity 6:04 / Flexibility 8:52 / Simplicity 11:13 / Craft 13:42 / Delight 15:47。
- 已证实要点（转述）：设计是有意图地做东西；每个功能都在索取用户的时间、注意力与信任；「选择做什么，往往就是决定不做什么」；Agency = putting people in control、offering choices、界面不挡路、不强行导向预定路径；犯错时 offer forgiveness——容易撤销、破坏性动作前 double-check、谨慎使用打断且只在大错前用；Responsibility 以隐私为起点（"Privacy is a human right"），不是能要多少信息而是以用户最佳利益行事。
- 旁证：中文视频页 https://developer.apple.com/cn/videos/play/wwdc2026/250/ 在搜索结果摘要中出现，印证上述主题（未单独抓取）。
- 页面列出的相关视频：WWDC17 802「Essential Design Principles」、WWDC26 290「Craft clear names for features and labels in your app」。

### 3. WWDC17 Session 802 · Essential Design Principles（2017-06-07）

- URL: https://developer.apple.com/videos/play/wwdc2017/802/
- 抓取：HTTP 200，正文转录仅拿到开头片段（Speaker: Mike Stern, Design Evangelism Team）即被截断；未依赖截断后的内容。
- 开头要点：Apple 用 "human interface" 而非 "user interface"，强调人在界面之前；设计是服务人，满足安全与可预测、知识与意义、达成目标、美与愉悦等需求。
- 检索摘要（搜索结果片段，未独立抓正文）显示该演讲覆盖 Wayfinding、Feedback（completion / errors）、Consistency、Mental Model、Proximity、Grouping、Mapping、Affordance、Progressive Disclosure、80/20 等。**这些细节未在一手正文中核实**，SKILL.md 未引用该演讲的细节，仅作为「Apple 长期使用 progressive disclosure、feedback 等观念」的背景。

### 4. HIG 各专题页（均 HTTP 200，已读正文）

| 主题 | URL（抓取时加 `.md`） | 写入 SKILL.md 的关键依据 |
|---|---|---|
| Feedback | https://developer.apple.com/design/human-interface-guidelines/feedback | 反馈告知正在发生什么/下一步/结果/避免错误；强度与重要性匹配；警报打断上下文、过度使用失去冲击力；仅在不可预期且不可逆的数据丢失前警告；整合状态到界面附近；重要完成才确认；命令不能执行时说明原因 |
| Alerts | https://developer.apple.com/design/human-interface-guidelines/alerts | 少用；不为纯信息弹；常见可撤销动作不弹；启动不弹；标题直白简短、说明只在有价值时加；按钮 1–2 词、动词、说结果，避免 Yes/No 与 OK（纯信息除外）；Cancel 始终叫 Cancel 且不作默认；破坏按钮用 destructive 样式、默认焦点不给破坏动作；最多 3 按钮；可抑制重复警报；caution 图标少用 |
| Settings | https://developer.apple.com/design/human-interface-guidelines/settings | 给最好的默认、最小化设置数量、尊重系统设置不造重复开关、通用不常改的放设置、任务相关就地改、Cmd+, 与位置预期 |
| Buttons | https://developer.apple.com/design/human-interface-guidelines/buttons | Style/Content/Role；显眼按钮每视图 1–2 个；用样式而非尺寸区分；primary = 最可能动作，**破坏动作不授 primary**；macOS 最小 20×20pt、通用 44×44pt；自绘按钮必须有按压态；省略号用于打开新窗口/视图 |
| Motion | https://developer.apple.com/design/human-interface-guidelines/motion | 有目的、不喧宾夺主；运动可选（不作唯一信息通道）；简短精确；高频交互一般不加动画；让人可取消、不被动画困住 |
| Accessibility | https://developer.apple.com/design/human-interface-guidelines/accessibility | 对比度（≤17pt 4.5:1，18pt/粗体 3:1）；不止靠颜色；macOS 默认 13pt 最小 10pt、可放大 ≥200%；控件 macOS 默认 28×28pt、最小 20×20pt；键盘全可达；减少限时/自动消失元素；Reduce Motion 用淡化替代位移/缩放/周边运动；认知可达性 |
| Loading | https://developer.apple.com/design/human-interface-guidelines/loading | 尽量在察觉前完成；尽快显示内容；让用户可做别的；仅对可感知等待用指示器；告知正在加载及大概多久 |
| Progress indicators | https://developer.apple.com/design/human-interface-guidelines/progress-indicators | 尽量 determinate；进度要诚实；保持运动表示仍在进行；卡住要说明与给操作；别用含糊的 "loading"；可行时允许 halt；取消丢进度要确认 |
| Disclosure controls | https://developer.apple.com/design/human-interface-guidelines/disclosure-controls | 默认隐藏高级功能减少淹没；三角形方向；描述性标签；一个视图最多一个；控件靠近展开内容 |
| Onboarding | https://developer.apple.com/design/human-interface-guidelines/onboarding | 最好的 onboarding 是不需要；互动式教学；上下文 tips 优于单一流程；可跳过、跳过后别再弹、之后找得到；推迟非必要设置、给合理默认；权限在需要时请求 |
| Modality | https://developer.apple.com/design/human-interface-guidelines/modality | 仅有明确收益时模态；简短顺畅；别做成 app 里的 app；明确标题；始终有显眼退出；关闭可能丢内容先说明；不叠加多个 modal/alert |
| Privacy | https://developer.apple.com/design/human-interface-guidelines/privacy | 只取必需、用到时才请求、说明用途；在设备端处理；purpose string 要简短、完整句、具体、主动；不诱导授权；安全存储、不存明文、不发明认证方案、不假设当前用户 |
| Entering data | https://developer.apple.com/design/human-interface-guidelines/entering-data | 能从系统获取就别问；清晰标签/示例/合理默认；**永不预填密码**；安全输入框；能给选项就别让人打字；输入时动态校验；必需项满足后才启用继续；macOS 截断可用 expansion tooltip |
| Undo and redo | https://developer.apple.com/design/human-interface-guidelines/undo-and-redo | 帮用户预判撤销结果（菜单写具体对象）；撤销结果要可见（滚动/高亮）；不限次数；可批量撤销；macOS 放 Edit 菜单 + Cmd-Z / Shift-Cmd-Z；能恢复就给人探索的底气 |
| Writing | https://developer.apple.com/design/human-interface-guidelines/writing | 先定 voice 再按情境调 tone；be clear；action oriented（动词、别 "Click here"）；建立语言模式（Get Started/Continue/Done）；少用所有格、避免 "we"；空状态给下一步；错误贴近问题、不指责、给修法、别 "oops!"；设置标签说「开启会怎样」；输入给 hint/placeholder、正面指示；大小写风格一致；为本地化写作 |
| Offering help | https://developer.apple.com/design/human-interface-guidelines/offering-help | 帮助贴近当前动作、可关闭；tips 短、可行动、有频率上限；macOS tooltip 描述动作、常以动词开头、不复述控件名、约 60–75 字符 |
| Searching | https://developer.apple.com/design/human-interface-guidelines/searching | 搜索重要就给主位置；单一清晰入口；显示搜索范围；给建议；搜索历史要考虑隐私、可清除 |
| Designing for macOS | https://developer.apple.com/design/human-interface-guidelines/designing-for-macos | 大屏、键鼠为主、多任务；更少嵌套、更多内容、减少模态；可缩放/移动/全屏；菜单栏、快捷键、键盘优先；高精度输入；允许个性化 |
| HIG 索引 / Patterns / Getting started | https://developer.apple.com/design/human-interface-guidelines ；.../patterns ；.../getting-started | 目录结构：Design fundamentals / Foundations / Patterns / Components / Inputs / Technologies |

### 5. App Store Connect 帮助 · Reduced Motion evaluation criteria（中文页；辅证）

- URL: https://developer.apple.com/cn/help/app-store-connect/manage-app-accessibility/reduced-motion-evaluation-criteria （英文页应为 /help/app-store-connect/manage-app-accessibility/reduced-motion-evaluation-criteria）
- 抓取：返回页面并含导航，但正文在输出中被截断，未逐字核实；据检索摘要：动态效果可致头晕/恶心，缩放、旋转、周边运动是触发因素，非必要动画可移除或替换为淡化。
- 用途：仅作为「减弱动态效果」必要性的旁证；SKILL.md 的可访问性条目以 HIG Accessibility 页为准。**正文未完整核实**。

## 二、二手来源（仅作历史背景，未作为操作依据）

- **iOS 7 的三个主题 Clarity / Deference / Depth**：来自 2013 年 Apple 给开发者的 iOS 7 过渡指南，原始指南需开发者账号、未能直接抓取；经 TechCrunch、The Verge、MacRumors 等报道转述（如 https://techcrunch.com/2013/06/10/apple-publishes-ios-7-transition-guide-to-help-developers-adopt-flat-design/ 、https://www.macrumors.com/2014/05/13/ios-hig-ibooks/ ）。SKILL.md 仅在 §1 历史注中提及，并明确标为二手；不将「拟物/玻璃/阴影」当作原则。
- WWDCNotes 等社区的 WWDC17 802 笔记（如 https://github.com/WWDCNotes/Content ）：作为检索线索，未直接引用。

## 三、未验证、抓取失败或刻意未采用之处

1. **不存在的 slug**：直接请求 `hierarchy`、`harmony`、`consistency`、`progressive-disclosure`、`error-handling` 等 HIG 页面均为 404。这些概念不在同名独立页，而分别在 Design principles（Hierarchy / Consistency / Responsibility 等）、Disclosure controls（Progressive Disclosure）与 Writing / Feedback（错误文案）中；SKILL.md 因而按「原则 + 专题」组织，不伪造独立页 URL。检索早期的「Hierarchy、Harmony、Consistency」提法来自任务说明的猜测，不是当前 HIG 的页名。
2. **WWDC26 250 讲稿截断**：只核实到 Intro、Purpose、Agency 与 Responsibility 开头；后半场（Familiarity 至 Delight）内容取自 HIG Design principles 正文，未引用演讲中未核实的说法。
3. **WWDC17 802 正文截断**：仅核实开头；其详细概念（Proximity、Affordance 等）未写入 SKILL.md 作为依据。
4. **Reduce Motion 评估标准正文**：中文页正文被截断，仅据检索摘要，已在 §5 标注为旁证。
5. **HIG 未单独抓取的页面**：Alerts 的 macOS 附加能力（suppression checkbox、Help、accessory icon）来自 Alerts 正文的 Anatomy 列表；若需实现级细节请回查原页。Layout、Color、Typography、Materials、Text fields 等 Foundations 页未单独抓取，SKILL.md 未对其作具体数值声称（唯一数值来自 Accessibility 与 Buttons 页，均已核实）。
6. **无用户研究数据**：本 skill 不含 Apple 的转化率/可用性实验数据；文中「为什么」为对 Apple 公开设计原则的认知解释与设计推理，不是实验结论。可用性判断请以真实用户测试为准。
7. **时效性**：Apple 于 2026-06-08 重新引入 Design principles（Purpose/Agency/Responsibility/Familiarity/Flexibility/Simplicity/Craft/Delight），取代此前以 clarity/deference/depth 为标志的表述框架；HIG 会持续更新，引用时请回查当前版本。
8. **抓取工具差异**：`web_fetch` 对 WWDC 视频页与 App Store Connect 帮助页会截断长正文；HIG 正文通过 HTTP 直接读取 `.md` 获取。抓取到的页面版权归 Apple Inc. 所有，本 skill 仅作学习与设计参考之用。

## 四、SKILL.md 中来源与条文的对应关系（便于追溯）

- §1 总纲、8 条原则表格 → HIG Design principles + WWDC26 250（Purpose/Agency/Responsibility 部分）。
- P1 目的先行 → Purpose、Simplicity（Hierarchy）、Buttons 主按钮数量、Onboarding（推迟非必要设置）。
- P2 直接操作 → Agency（Stay out of the way）、Designing for macOS（键盘优先、减少模态）、Feedback（状态就地）、Writing（空状态下一步）。
- P3 渐进披露 → Disclosure controls、Settings、Onboarding（默认值）、Design principles（Simplicity）。
- P4 一致与可预期 → Familiarity、Design principles（Consistency、Feedback）、Offering help（tooltip）、Undo（菜单命名系统化）、Writing（语言模式/术语一致）。
- P5 即时反馈 → Feedback、Alerts（少用、分级）、Buttons（按压态）、Loading、Progress indicators、Writing（错误）、Accessibility（不只靠颜色）。
- P6 可控与恢复 → Agency（recover from mistakes）、Undo and redo、Modality（不丢未保存内容）、Onboarding（可跳过）。
- P7 防错与危险操作 → Agency（double-check）、Alerts（标题/正文/按钮/破坏样式/默认焦点）、Modality（不叠加）、Entering data（动态校验）、Privacy。
- P8 隐私与信任 → Responsibility、Privacy、Entering data（不预填密码、安全输入框）。
- P9 文案 → Writing、Alerts（文案）、Offering help（tooltip）、Entering data（动态校验文案）、Feedback（错误说明）。
- P10 动效与工艺 → Motion、Craft、Delight、Accessibility（Reduce Motion、对比度、命中区）、Feedback（状态完整）。
- §3 密码管理器/自动输入 → 由 P6–P9 推导到高信任场景，属于应用性综合，不对应 Apple 专门页面；Apple 与密码/认证最相关的原文依据是 Privacy、Entering data（永不预填密码）、Alerts、Undo、Responsibility。
- §4 可访问性底线 → Accessibility、Buttons（尺寸；桌面最小 20×20pt 系 Button 页，macOS 默认 28×28pt 系 Accessibility 页）、Loading/Progress（自动消失与取消）。
- §5 工作流、§6 Checklist、§7 边界 → 综合上述页面与实践整理，非 Apple 原文结构。
