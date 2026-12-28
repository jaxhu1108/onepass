fn main() {
    // 更新服务器地址由构建时环境变量注入（见 src/update.rs），变化时重新编译。
    println!("cargo:rerun-if-env-changed=ONEPASS_UPDATE_LAN_BASE");
    println!("cargo:rerun-if-env-changed=ONEPASS_UPDATE_PUBLIC_BASE");
}
