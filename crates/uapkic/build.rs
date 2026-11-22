use std::env;
use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let uapkic_src = manifest_dir
        .join("../../third_party/uapki/library/uapkic")
        .canonicalize()
        .expect("third_party/uapki submodule is missing; run `git submodule update --init`");
    let include_dir = uapkic_src.join("include");

    // Build only the uapkic library, static, position independent (the core will later be a cdylib for
    // UniFFI). UAPKI_DISABLE_COPY stops the upstream post-build step that copies the artefact into the
    // source tree.
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();

    let mut cfg = cmake::Config::new(&uapkic_src);
    cfg.define("UAPKI_LIBS_TYPE", "STATIC")
        .define("UAPKI_DISABLE_COPY", "ON")
        .define("CMAKE_POSITION_INDEPENDENT_CODE", "ON")
        .define("CMAKE_BUILD_TYPE", "Release")
        .build_target("uapkic");

    if target_os == "android" {
        configure_android(&mut cfg);
    }
    let dst = cfg.build();

    let lib_dir = dst.join("build");
    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    println!("cargo:rustc-link-lib=static=uapkic");

    if target_os != "android" && target_os != "windows" {
        println!("cargo:rustc-link-lib=pthread");
    }
    if target_os == "windows" {
        println!("cargo:rustc-link-lib=bcrypt");
    }

    let bindings = bindgen::Builder::default()
        .header(manifest_dir.join("wrapper.h").to_string_lossy())
        .clang_arg(format!("-I{}", include_dir.display()))
        .clang_arg(format!("-I{}", uapkic_src.display()))
        .allowlist_function("ba_.*")
        .allowlist_function("dstu4145_.*")
        .allowlist_function("dstu7564_.*")
        .allowlist_function("dstu7624_.*")
        .allowlist_function("ec_.*")
        .allowlist_function("hash.*")
        .allowlist_function("key_wrap_.*")
        .allowlist_function("key_unwrap_.*")
        .allowlist_function("drbg_.*")
        .allowlist_function("pbkdf2")
        .allowlist_type("ByteArray")
        .allowlist_type("EcCtx")
        .allowlist_type("EcParamsId")
        .allowlist_type("Dstu4145Ctx")
        .allowlist_type("Dstu7564Ctx")
        .allowlist_type("Dstu7624Ctx")
        .allowlist_type("Dstu7624SboxId")
        .allowlist_type("DrbgCtx")
        .allowlist_type("HashAlg")
        .allowlist_type("HashCtx")
        .allowlist_var("RET_.*")
        .allowlist_var("DSTU7624_WRAP_IV_SIZE")
        .rustified_enum("EcParamsId")
        .rustified_enum("Dstu7624SboxId")
        .rustified_enum("HashAlg")
        .layout_tests(false)
        .generate()
        .expect("bindgen failed on uapkic headers");

    let out = PathBuf::from(env::var("OUT_DIR").unwrap());
    bindings
        .write_to_file(out.join("bindings.rs"))
        .expect("cannot write bindings.rs");

    println!("cargo:rerun-if-env-changed=CMAKE_MAKE_PROGRAM");
    println!("cargo:rerun-if-changed=wrapper.h");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed={}", include_dir.display());
    println!(
        "cargo:rerun-if-changed={}",
        uapkic_src.join("src").display()
    );
}

/// Cross-compilation for Android (run through `cargo ndk`): use the NDK's own CMake toolchain file, and give
/// CMake the host `make`, which the toolchain file does not look up on PATH.
fn configure_android(cfg: &mut cmake::Config) {
    let ndk = [
        "ANDROID_NDK_HOME",
        "ANDROID_NDK_ROOT",
        "ANDROID_NDK",
        "NDK_HOME",
    ]
    .iter()
    .find_map(env::var_os)
    .map(PathBuf::from)
    .expect("set ANDROID_NDK_HOME to the Android NDK to build uapkic for Android");
    let toolchain = ndk.join("build/cmake/android.toolchain.cmake");
    assert!(
        toolchain.is_file(),
        "{} not found; is ANDROID_NDK_HOME an NDK directory?",
        toolchain.display()
    );

    let abi = match env::var("CARGO_CFG_TARGET_ARCH")
        .unwrap_or_default()
        .as_str()
    {
        "aarch64" => "arm64-v8a",
        "x86_64" => "x86_64",
        "arm" => "armeabi-v7a",
        "x86" => "x86",
        other => panic!("unsupported Android architecture {other}"),
    };
    // cargo-ndk exports the API level it was given; the spec's Android baseline is API 28.
    let platform = env::var("CARGO_NDK_ANDROID_PLATFORM").unwrap_or_else(|_| "28".to_string());

    cfg.define("CMAKE_TOOLCHAIN_FILE", &toolchain)
        .define("ANDROID_ABI", abi)
        .define("ANDROID_PLATFORM", format!("android-{platform}"))
        .define("ANDROID_STL", "none");

    if env::var_os("CMAKE_MAKE_PROGRAM").is_none() {
        if let Some(make) = find_on_path("make") {
            cfg.define("CMAKE_MAKE_PROGRAM", make);
        }
    }
    println!("cargo:rerun-if-env-changed=ANDROID_NDK_HOME");
    println!("cargo:rerun-if-env-changed=CARGO_NDK_ANDROID_PLATFORM");
}

/// First executable named `name` on PATH, if any.
fn find_on_path(name: &str) -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|candidate| candidate.is_file())
}
