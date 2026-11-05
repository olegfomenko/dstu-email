#ifndef _PKCS11T_UA_H_
#define _PKCS11T_UA_H_ 1

#ifndef CKD_VENDOR_DEFINED
#define CKD_VENDOR_DEFINED       0x80000000UL
#endif

/* Механізми */
#define CKM_DSTU9311_ECB                   (CKM_VENDOR_DEFINED + 0x00420011UL)
#define CKM_DSTU9311_CNT                   (CKM_VENDOR_DEFINED + 0x00420012UL)
#define CKM_DSTU9311_CFB                   (CKM_VENDOR_DEFINED + 0x00420013UL)
#define CKM_DSTU9311_MAC                   (CKM_VENDOR_DEFINED + 0x00420014UL)
#define CKM_DSTU9311_MAC_GENERAL           (CKM_VENDOR_DEFINED + 0x00420015UL)

/* Застаріле, ГОСТ 28147 додано в офіціні заголовки, тому потрібно його перевизначити
 * надалі замість *GOST28147* використовуйте аналогічні позначення *DSTU9311* */
#undef CKM_GOST28147_ECB
#undef CKM_GOST28147_MAC
#undef CKM_GOST28147_KEY_GEN
#undef CKK_GOST28147
#define CKM_GOST28147_ECB                  CKM_DSTU9311_ECB
#define CKM_GOST28147_CNT                  CKM_DSTU9311_CNT
#define CKM_GOST28147_CFB                  CKM_DSTU9311_CFB
#define CKM_GOST28147_MAC                  CKM_DSTU9311_MAC
#define CKM_GOST28147_MAC_GENERAL          CKM_DSTU9311_MAC_GENERAL

/* визначені ТЕХНІЧНИМИ СПЕЦИФІКАЦІЯМИ до RFC 5652 затвердженими наказом
 * Адміністрації Держспецзв'язку від 27 жовтня 2020 року N 687 */
#define CKM_DSTU9311_WRAP                   (CKM_VENDOR_DEFINED + 0x00420016UL)
#define CKM_GOST28147_WRAP                  CKM_DSTU9311_WRAP
#define CKM_KALYNA_WRAP                     (CKM_VENDOR_DEFINED + 0x00420017UL)

#define CKM_GOST34311                       (CKM_VENDOR_DEFINED + 0x00420021UL)
#define CKM_KUPYNA256                       (CKM_VENDOR_DEFINED + 0x00420022UL)
#define CKM_KUPYNA384                       (CKM_VENDOR_DEFINED + 0x00420023UL)
#define CKM_KUPYNA512                       (CKM_VENDOR_DEFINED + 0x00420024UL)

#define CKM_GOST34311_HMAC                  (CKM_VENDOR_DEFINED + 0x00420025UL)
#define CKM_GOST34311_HMAC_GENERAL          (CKM_VENDOR_DEFINED + 0x00420026UL)
#define CKM_GOST34311_HMAC_KEY_GEN          (CKM_VENDOR_DEFINED + 0x00420027UL)

#define CKM_KUPYNA_256_KMAC                 (CKM_VENDOR_DEFINED + 0x00420028UL)
#define CKM_KUPYNA_256_KMAC_GENERAL         (CKM_VENDOR_DEFINED + 0x00420029UL)
#define CKM_KUPYNA_256_KMAC_KEY_GEN         (CKM_VENDOR_DEFINED + 0x0042002AUL)

#define CKM_KUPYNA_384_KMAC                 (CKM_VENDOR_DEFINED + 0x0042002BUL)
#define CKM_KUPYNA_384_KMAC_GENERAL         (CKM_VENDOR_DEFINED + 0x0042002CUL)
#define CKM_KUPYNA_384_KMAC_KEY_GEN         (CKM_VENDOR_DEFINED + 0x0042002DUL)

#define CKM_KUPYNA_512_KMAC                 (CKM_VENDOR_DEFINED + 0x0042002EUL)
#define CKM_KUPYNA_512_KMAC_GENERAL         (CKM_VENDOR_DEFINED + 0x0042002FUL)
#define CKM_KUPYNA_512_KMAC_KEY_GEN         (CKM_VENDOR_DEFINED + 0x00420030UL)

#define CKM_DSTU4145                        (CKM_VENDOR_DEFINED + 0x00420031UL)
#define CKM_DSTU4145_WITH_GOST34311         (CKM_VENDOR_DEFINED + 0x00420032UL)
#define CKM_DSTU4145_WITH_KUPYNA256         (CKM_VENDOR_DEFINED + 0x00420033UL)
#define CKM_DSTU4145_WITH_KUPYNA384         (CKM_VENDOR_DEFINED + 0x00420034UL)
#define CKM_DSTU4145_WITH_KUPYNA512         (CKM_VENDOR_DEFINED + 0x00420035UL)
#define CKM_VERSHYNA                        (CKM_VENDOR_DEFINED + 0x00420038UL)
#define CKM_SKELYA                          (CKM_VENDOR_DEFINED + 0x00420039UL)
// not used:  #define CKM_SKELYA_KEM              (CKM_VENDOR_DEFINED + 0x0042003AUL)

#define CKM_DSTU9311_KEY_GEN                (CKM_VENDOR_DEFINED + 0x00420041UL)
#define CKM_GOST28147_KEY_GEN               CKM_DSTU9311_KEY_GEN
#define CKM_DSTU4145_KEY_PAIR_GEN           (CKM_VENDOR_DEFINED + 0x00420042UL)

#define CKM_DSTU4145_ECDH_DERIVE            (CKM_VENDOR_DEFINED + 0x00420043UL)
#define CKM_DSTU4145_ECDH_COFACTOR_DERIVE   (CKM_VENDOR_DEFINED + 0x00420044UL)

#define CKM_KALYNA_BLOCK128_KEY_GEN         (CKM_VENDOR_DEFINED + 0x00420045UL)
#define CKM_KALYNA_BLOCK256_KEY_GEN         (CKM_VENDOR_DEFINED + 0x00420046UL)
#define CKM_KALYNA_BLOCK512_KEY_GEN         (CKM_VENDOR_DEFINED + 0x00420047UL)

#define CKM_VERSHYNA_KEY_PAIR_GEN           (CKM_VENDOR_DEFINED + 0x00420048UL)
#define CKM_SKELYA_KEY_PAIR_GEN             (CKM_VENDOR_DEFINED + 0x00420049UL)

#define CKM_KALYNA_BLOCK128_XTS_KEY_GEN     (CKM_VENDOR_DEFINED + 0x0042004BUL)
#define CKM_KALYNA_BLOCK256_XTS_KEY_GEN     (CKM_VENDOR_DEFINED + 0x0042004CUL)
#define CKM_KALYNA_BLOCK512_XTS_KEY_GEN     (CKM_VENDOR_DEFINED + 0x0042004DUL)
#define CKM_STRUMOK_KEY_GEN                 (CKM_VENDOR_DEFINED + 0x0042004EUL)
#define CKM_STRUMOK                         (CKM_VENDOR_DEFINED + 0x00420050UL)

#define CKM_KALYNA_ECB                      (CKM_VENDOR_DEFINED + 0x00420051UL)
#define CKM_KALYNA_CTR                      (CKM_VENDOR_DEFINED + 0x00420052UL)
#define CKM_KALYNA_CFB                      (CKM_VENDOR_DEFINED + 0x00420053UL)
#define CKM_KALYNA_OFB                      (CKM_VENDOR_DEFINED + 0x00420054UL)
#define CKM_KALYNA_CBC                      (CKM_VENDOR_DEFINED + 0x00420055UL)
#define CKM_KALYNA_GCM                      (CKM_VENDOR_DEFINED + 0x00420056UL)
#define CKM_KALYNA_CCM                      (CKM_VENDOR_DEFINED + 0x00420057UL)
#define CKM_KALYNA_KW                       (CKM_VENDOR_DEFINED + 0x00420058UL)
#define CKM_KALYNA_XTS                      (CKM_VENDOR_DEFINED + 0x00420059UL)
#define CKM_KALYNA_CMAC                     (CKM_VENDOR_DEFINED + 0x0042005AUL)
#define CKM_KALYNA_CMAC_GENERAL             (CKM_VENDOR_DEFINED + 0x0042005BUL)
#define CKM_KALYNA_GMAC                     (CKM_VENDOR_DEFINED + 0x0042005CUL)
#define CKM_KALYNA_CBC_PAD                  (CKM_VENDOR_DEFINED + 0x0042005DUL)
#define CKM_KALYNA_KW_PAD                   (CKM_VENDOR_DEFINED + 0x0042005EUL)

/* ДСТУ 9041:2020 */
#define CKM_EVSUG                           (CKM_VENDOR_DEFINED + 0x00420063UL)
#define CKM_EVSUG_KEY_GEN                   (CKM_VENDOR_DEFINED + 0x00420064UL)

/* Типи ключів */
#define CKK_DSTU9311                        (CKK_VENDOR_DEFINED + 0x00420111UL)
#define CKK_GOST28147                       CKK_DSTU9311

#define CKK_KALYNA_BLOCK128                 (CKK_VENDOR_DEFINED + 0x00420112UL)
#define CKK_KALYNA_BLOCK256                 (CKK_VENDOR_DEFINED + 0x00420113UL)
#define CKK_KALYNA_BLOCK512                 (CKK_VENDOR_DEFINED + 0x00420114UL)

#define CKK_KALYNA_BLOCK128_XTS             (CKK_VENDOR_DEFINED + 0x00420115UL)
#define CKK_KALYNA_BLOCK256_XTS             (CKK_VENDOR_DEFINED + 0x00420116UL)
#define CKK_KALYNA_BLOCK512_XTS             (CKK_VENDOR_DEFINED + 0x00420117UL)

#define CKK_STRUMOK                         (CKK_VENDOR_DEFINED + 0x00420118UL)

#define CKK_DSTU4145                        (CKK_VENDOR_DEFINED + 0x00420131UL)
#define CKK_VERSHYNA                        (CKK_VENDOR_DEFINED + 0x00420138UL)
#define CKK_SKELYA                          (CKK_VENDOR_DEFINED + 0x00420139UL)

/* ДСТУ 9041:2020 */
/* Для кожного типу загальносистемних параметрів може бути 4 різні довжини ключа 256, 384, 512, 784 */
#define CKK_EVSUG_TYPE_1                    (CKK_VENDOR_DEFINED + 0x0042013AUL)
#define CKK_EVSUG_TYPE_2                    (CKK_VENDOR_DEFINED + 0x0042013BUL)
#define CKK_EVSUG_TYPE_3                    (CKK_VENDOR_DEFINED + 0x0042013CUL)
#define CKK_EVSUG_TYPE_4                    (CKK_VENDOR_DEFINED + 0x0042013DUL)
#define CKK_EVSUG_TYPE_5                    (CKK_VENDOR_DEFINED + 0x0042013EUL)

/* Ключі Купина KMAC */
#define CKK_GOST34311_HMAC                  (CKK_VENDOR_DEFINED + 0x0042013FUL)
#define CKK_KUPYNA_256_KMAC                 (CKK_VENDOR_DEFINED + 0x00420140UL)
#define CKK_KUPYNA_384_KMAC                 (CKK_VENDOR_DEFINED + 0x00420141UL)
#define CKK_KUPYNA_512_KMAC                 (CKK_VENDOR_DEFINED + 0x00420142UL)

/* Функції вироблення ключів */
#define CKD_GOST34311_KDF                   (CKD_VENDOR_DEFINED + 0x00420211UL)
#define CKD_KUPYNA256_KDF                   (CKD_VENDOR_DEFINED + 0x00420212UL)
#define CKD_KUPYNA384_KDF                   (CKD_VENDOR_DEFINED + 0x00420213UL)
#define CKD_KUPYNA512_KDF                   (CKD_VENDOR_DEFINED + 0x00420214UL)

/* Атрибути для ГОСТ 28147 та ГОСТ 34.311 */
#define CKA_SBOX                            (CKA_VENDOR_DEFINED + 0x00420311UL)

/*
 * Параметри для CKM_KALYNA_CCM - ДСТУ 7624:2014 р.13.
 *
 * В CK_CCM_PARAMS відсутнє одне поле: N_B, розмір поля довжини повідомлення.
 * Для цього додано поле ulLengthFieldLen, яке визначає розмір поля довжини 
 * повідомлення в байтах. До цього поля структура аналогічна CK_CCM_PARAMS.
 * Можливе використання CK_CCM_PARAMS, тоді ulLengthFieldLen = CK_KALYNA_CCM_NB_DEFAULT
 */
typedef struct CK_KALYNA_CCM_PARAMS {
    CK_ULONG    ulDataLen;        /* Довжина конфіденційної частини повідомлення M */
    CK_BYTE_PTR pNonce;           /* Синхропосилка S */
    CK_ULONG    ulNonceLen;       /* Довжина синхропосилки S */
    CK_BYTE_PTR pAAD;             /* Відкрита частина повідомлення O */
    CK_ULONG    ulAADLen;         /* Довжина відкритої частини повідомлення O */
    CK_ULONG    ulMACLen;         /* Довжина імітоватвки в байтах */
	CK_ULONG    ulLengthFieldLen; /* Довжина поля довжини повідомлення в байтах (N_B) */
} CK_KALYNA_CCM_PARAMS;

typedef CK_KALYNA_CCM_PARAMS CK_PTR CK_KALYNA_CCM_PARAMS_PTR;

/* Якщо використовується CK_CCM_PARAMS, то ulLengthFieldLen = CK_KALYNA_CCM_NB_DEFAULT */
#define CK_KALYNA_CCM_NB_DEFAULT 4

/* Параметри для генерації ключа алгоритму ВЕРШИНА для CKA_PARAMETER_SET */
typedef CK_ULONG CK_VERSHYNA_PARAMETER_SET_TYPE;
#define CKP_VERSHYNA_128_64    0x00000001UL
#define CKP_VERSHYNA_256_128   0x00000002UL
#define CKP_VERSHYNA_384_192   0x00000003UL
#define CKP_VERSHYNA_512_256   0x00000004UL

/* Параметри для генерації ключа алгоритму СКЕЛЯ для CKA_PARAMETER_SET */
typedef CK_ULONG CK_SKELYA_PARAMETER_SET_TYPE;
#define CKP_SKELYA_256_128 0x00000001UL
#define CKP_SKELYA_384_192 0x00000002UL
#define CKP_SKELYA_512_256 0x00000003UL

/* Коди помилок для зворотньої сумісності, в нових реалізаціях рекомендується
 * максимально використовувати з pkcs11t.h */
#define CKR_SBOX_NOT_FOUND                  (CKR_VENDOR_DEFINED + 0x00420403UL)
#define CKR_EC_PARAMS_NOT_FOUND             (CKR_VENDOR_DEFINED + 0x00420406UL)
#define CKR_EC_PARAMS_INVALID               (CKR_VENDOR_DEFINED + 0x00420409UL)
#define CKR_PRIVATE_KEY_NOT_FOUND           (CKR_VENDOR_DEFINED + 0x00420404UL)
#define CKR_PUBLIC_KEY_NOT_FOUND            (CKR_VENDOR_DEFINED + 0x00420405UL)
#define CKR_EC_POINT_INVALID                (CKR_VENDOR_DEFINED + 0x00420414UL)
#define CKR_EC_KEY_INVALID                  (CKR_VENDOR_DEFINED + 0x00420413UL)
#define CKR_ID_ALREADY_EXIST                (CKR_VENDOR_DEFINED + 0x00420416UL)
#define CKR_OID_INCORRECT                   (CKR_VENDOR_DEFINED + 0x00420418UL)
#define CKR_DIAGNOSTIC_ERROR                (CKR_VENDOR_DEFINED + 0x00420419UL)

#endif /* _PKCS11T_UA_H_ */
