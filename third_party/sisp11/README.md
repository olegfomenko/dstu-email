# sisp11: vendor PKCS #11 library for the DIAMOND 2000 token

Vendored binary release of `sisp11` v1.12 from SpecInfoSystems (
`sisp11-v1.12.zip`, https://specinfosystems.com/diamond/).

| Path                                         | Content                                                                                                                                                                                   |
|----------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| `include/pkcs11.h`, `pkcs11t.h`, `pkcs11f.h` | OASIS PKCS #11 v3.2 headers                                                                                                                                                               |
| `include/pkcs11t-ua.h`                       | Vendor-defined Ukrainian mechanisms, key types and error codes (`CKM_DSTU4145`, `CKM_KALYNA_WRAP`, `CKD_KUPYNA256_KDF`, …); the constants are listed in `docs/spec_v0.1.md` 5.12.5        |
| `include/pkcs11t-sis.h`                      | Vendor attributes (key attestation, presence detection)                                                                                                                                   |
| `lib/macos-universal/libsisp11.dylib`        | macOS universal binary (x86_64, arm64), code-signed by Developer ID team `37JVULT3PM` ("SPETSINFOSYSTEMY, TOV"); uses the system PC/SC framework, no driver                               |
| `lib/android-arm64-v8a/libsisp11.so`         | Android arm64 build (API 24+); reaches the token over USB through libusb, from the file descriptor of the connection the app opens, passed in the environment variable `ANDROID_SCARD_FD` |
