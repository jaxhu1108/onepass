/*
 * 为已编译好的 onepass.exe 注入图标与版本信息资源。
 * 纯 JS 实现（resedit），不依赖 windres / rc.exe / Windows SDK。
 *
 * 用法: node tools/inject_res.cjs <onepass.exe> <assets/icon.ico> [版本号，如 1.0.0.0]
 * 依赖: npm i resedit   （在项目根或设置 NODE_PATH 指向含 resedit 的 node_modules）
 */
const fs = require("fs");

const exePath = process.argv[2];
const icoPath = process.argv[3];
const version = process.argv[4] || "1.0.0.0";
if (!exePath || !icoPath) {
  console.error("usage: node inject_res.cjs <exe> <ico> [version]");
  process.exit(2);
}

require("resedit/cjs")
  .load()
  .then((RE) => {
    const data = fs.readFileSync(exePath);
    const exe = RE.NtExecutable.from(data, { ignoreCert: true });
    const res = RE.NtExecutableResource.from(exe);

    // ---- 图标（RT_ICON + RT_GROUP_ICON）----
    const iconFile = RE.Data.IconFile.from(fs.readFileSync(icoPath));
    RE.Resource.IconGroupEntry.replaceIconsForResource(
      res.entries,
      1,
      1033,
      iconFile.icons.map((item) => item.data)
    );

    // ---- 版本信息（VS_VERSION_INFO）----
    const parts = version.split(".").map((n) => parseInt(n, 10) || 0);
    const [maj = 1, min = 0, mic = 0, rev = 0] = parts;
    let vi = RE.Resource.VersionInfo.fromEntries(res.entries)[0];
    if (!vi) {
      vi = RE.Resource.VersionInfo.createEmpty();
    }
    vi.setFileVersion(maj, min, mic, rev, 1033);
    vi.setProductVersion(maj, min, mic, rev, 1033);
    vi.setStringValues(
      { lang: 1033, codepage: 1200 },
      {
        FileDescription: "OnePass - KeePass / MacPass compatible password manager",
        ProductName: "OnePass",
        OriginalFilename: "onepass.exe",
        InternalName: "onepass",
        FileVersion: version,
        ProductVersion: version,
        LegalCopyright: "Copyright (C) 2026 OnePass",
      }
    );
    vi.outputToResourceEntries(res.entries);

    res.outputResource(exe);
    const out = Buffer.from(exe.generate());
    fs.writeFileSync(exePath, out);
    console.log("[inject_res] resources injected into", exePath, "->", out.length, "bytes");
  })
  .catch((e) => {
    console.error("[inject_res] failed:", e);
    process.exit(1);
  });
