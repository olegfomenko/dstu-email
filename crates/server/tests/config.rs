use std::path::PathBuf;

use server::config::{Config, ConfigError};

#[test]
fn example_file_parses_and_defaults_apply() {
    let text = include_str!("../mail-server.example.toml");
    let c = Config::from_toml(text).unwrap();
    assert_eq!(c.listen, "127.0.0.1:8443");
    assert_eq!(c.server_id, "mail.example");
    assert_eq!(c.t_session_secs, 12 * 3600);
    assert_eq!(c.tls.cert_pem, PathBuf::from("tls-cert.pem"));
    assert_eq!(c.ca.root_der, PathBuf::from("ca_root.der"));
    assert_eq!(c.store.url, "postgres://mail:password@127.0.0.1/mail");

    let minimal = r#"
        listen = "[::1]:9000"
        server_id = "x"
        [tls]
        cert_pem = "c"
        key_pem = "k"
        [ca]
        root_der = "r"
        [store]
        url = "postgres://u:p@h/db"
    "#;
    let c = Config::from_toml(minimal).unwrap();
    assert_eq!(c.t_session_secs, 12 * 3600);
}

#[test]
fn a_missing_store_and_unknown_fields_are_refused() {
    let no_store = r#"
        listen = "a"
        server_id = "x"
        [tls]
        cert_pem = "c"
        key_pem = "k"
        [ca]
        root_der = "r"
    "#;
    assert!(matches!(
        Config::from_toml(no_store),
        Err(ConfigError::Load(_))
    ));
    let typo = format!("{no_store}\n[store]\nurl = \"postgres://u:p@h/db\"")
        .replace("server_id", "server-id");
    assert!(matches!(
        Config::from_toml(&typo),
        Err(ConfigError::Load(_))
    ));
}

#[test]
fn environment_overrides_the_file() {
    let dir = std::env::temp_dir().join(format!("mail-server-config-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("mail-server.toml");
    std::fs::write(&path, include_str!("../mail-server.example.toml")).unwrap();
    std::env::set_var("MAIL__STORE__URL", "postgres://env:secret@db/mail");
    std::env::set_var("MAIL__T_SESSION_SECS", "60");
    let c = Config::load(&path).unwrap();
    std::env::remove_var("MAIL__STORE__URL");
    std::env::remove_var("MAIL__T_SESSION_SECS");
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(c.store.url, "postgres://env:secret@db/mail");
    assert_eq!(c.t_session_secs, 60);
}
