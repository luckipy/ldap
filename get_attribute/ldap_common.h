#ifndef LDAP_COMMON_H
#define LDAP_COMMON_H

// Ép buộc dùng ANSI (Multi-byte) thay vì Unicode
#undef UNICODE
#undef _UNICODE
#define _MBCS

#define SECURITY_WIN32
#define _WIN32_WINNT 0x0600

#include <windows.h>
#include <winldap.h>
#include <security.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// ============================================================================
// TỰ ĐỊNH NGHĨA CẤU TRÚC CHO DC DISCOVERY (tránh phụ thuộc vào ntdsapi.h)
// ============================================================================
typedef struct _DOMAIN_CONTROLLER_INFOA {
    LPSTR DomainControllerName;
    LPSTR DomainControllerAddress;
    ULONG DomainControllerAddressType;
    GUID DomainGuid;
    LPSTR DomainName;
    LPSTR DnsForestName;
    ULONG Flags;
    LPSTR DcSiteName;
    LPSTR ClientSiteName;
} DOMAIN_CONTROLLER_INFOA, * PDOMAIN_CONTROLLER_INFOA;

// ============================================================================
// KHAI BÁO HÀM TỪ NETAPI32.DLL - Dùng __declspec(dllimport) để link đúng
// ============================================================================
extern "C" {
    __declspec(dllimport) DWORD WINAPI DsGetDcNameA(
        LPCSTR ComputerName,
        LPCSTR DomainName,
        GUID* DomainGuid,
        LPCSTR SiteName,
        ULONG Flags,
        PDOMAIN_CONTROLLER_INFOA* DomainControllerInfo
    );

    __declspec(dllimport) DWORD WINAPI NetApiBufferFree(LPVOID Buffer);
}

// Định nghĩa các hằng số LDAP thiếu
#ifndef LDAP_OPT_SSL
#define LDAP_OPT_SSL                   0x0a
#endif
#ifndef LDAP_OPT_SIGN
#define LDAP_OPT_SIGN                  0x95
#endif
#ifndef LDAP_OPT_ENCRYPT
#define LDAP_OPT_ENCRYPT               0x96
#endif
#ifndef LDAP_OPT_SERVER_CERTIFICATE
#define LDAP_OPT_SERVER_CERTIFICATE    0x81
#endif
#ifndef LDAP_OPT_ON
#define LDAP_OPT_ON                    ((void*)1)
#endif
#ifndef LDAP_OPT_OFF
#define LDAP_OPT_OFF                   ((void*)0)
#endif
#ifndef LDAP_AUTH_NEGOTIATE
#define LDAP_AUTH_NEGOTIATE            0x0486
#endif
#ifndef LDAP_SERVER_SD_FLAGS_OID
#define LDAP_SERVER_SD_FLAGS_OID       "1.2.840.113556.1.4.801"
#endif

// Định nghĩa UAC flags nếu SDK không có
#ifndef UF_SCRIPT
#define UF_SCRIPT                           0x00000001
#define UF_ACCOUNTDISABLE                   0x00000002
#define UF_HOMEDIR_REQUIRED                 0x00000008
#define UF_LOCKOUT                          0x00000010
#define UF_PASSWD_NOTREQD                   0x00000020
#define UF_PASSWD_CANT_CHANGE               0x00000040
#define UF_ENCRYPTED_TEXT_PWD_ALLOWED       0x00000080
#define UF_TEMP_DUPLICATE_ACCOUNT           0x00000100
#define UF_NORMAL_ACCOUNT                   0x00000200
#define UF_INTERDOMAIN_TRUST_ACCOUNT        0x00000800
#define UF_WORKSTATION_TRUST_ACCOUNT        0x00001000
#define UF_SERVER_TRUST_ACCOUNT             0x00002000
#define UF_DONT_EXPIRE_PASSWD               0x00010000
#define UF_MNS_LOGON_ACCOUNT                0x00020000
#define UF_SMARTCARD_REQUIRED               0x00040000
#define UF_TRUSTED_FOR_DELEGATION           0x00080000
#define UF_NOT_DELEGATED                    0x00100000
#define UF_USE_DES_KEY_ONLY                 0x00200000
#define UF_DONT_REQ_PREAUTH                 0x00400000
#define UF_PASSWORD_EXPIRED                 0x00800000
#define UF_TRUSTED_TO_AUTH_FOR_DELEGATION   0x01000000
#define UF_NO_AUTH_DATA_REQUIRED            0x02000000
#define UF_PARTIAL_SECRETS_ACCOUNT          0x04000000
#endif

// Khai báo hàm với extern "C" để tránh C++ name mangling
#ifdef __cplusplus
extern "C" {
#endif

    BOOLEAN ServerCertCallback(PLDAP Connection, PCCERT_CONTEXT pServerCert);
    char* GetDCHostName(void);
    char* BuildDefaultNamingContextFromDC(const char* dcHostname);
    LDAP* InitializeLDAPConnection(const char* dcAddress, BOOL useLdaps, char** outDcHostname);
    char* GetDefaultNamingContext(LDAP* ld, const char* dcHostname);
    char* FindObjectDN(LDAP* ld, const char* samAccountName, const char* searchBase);
    void    PrintLdapError(const char* context, ULONG ldapError);
    BERVAL* EncodePassword(const char* password);
    void    CleanupLDAP(LDAP* ld);
    LDAPControlA* BuildSDFlagsControl(DWORD sdFlags, char* buffer, struct berval* bervalStorage);
    void    FormatGUID(BYTE* guidBytes, char* output);
    void    FormatSID(BYTE* sidBytes, int length, char* output);
    int     BuildAttributeList(char* attributesStr, char** defaultAttrs, int defaultCount, char** attrs, int maxAttrs);
    void    DisplayAttributeValue(LDAP* ld, LDAPMessage* entry, const char* attrName);
    char* ValidateInput(char* input);
    wchar_t* CharToWChar(const char* str);
    char* WCharToChar(const wchar_t* wstr);

#ifdef __cplusplus
}
#endif

#endif