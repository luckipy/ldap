// Ép buộc dùng ANSI
#undef UNICODE
#undef _UNICODE
#define _MBCS

// Bỏ qua cảnh báo deprecated
#define _CRT_SECURE_NO_WARNINGS

// ============================================================================
// LINK THƯ VIỆN - Giải quyết lỗi unresolved external
// ============================================================================
#pragma comment(lib, "wldap32.lib")      // LDAP functions
#pragma comment(lib, "netapi32.lib")     // DsGetDcNameA, NetApiBufferFree
#pragma comment(lib, "advapi32.lib")     // ConvertSecurityDescriptorToStringSecurityDescriptorA

#include "ldap_common.h"

// ===========================================================================
// Hàm gọi lại chứng chỉ SSL – chấp nhận mọi chứng chỉ
// ===========================================================================
BOOLEAN ServerCertCallback(PLDAP Connection, PCCERT_CONTEXT pServerCert) {
    return TRUE;
}

// ===========================================================================
// Chuyển đổi chuỗi ANSI (UTF-8) sang UTF-16 LE
// ===========================================================================
wchar_t* CharToWChar(const char* str) {
    if (!str) return NULL;
    int len = MultiByteToWideChar(CP_UTF8, 0, str, -1, NULL, 0);
    if (len == 0) return NULL;
    wchar_t* wstr = (wchar_t*)malloc(len * sizeof(wchar_t));
    if (!wstr) return NULL;
    MultiByteToWideChar(CP_UTF8, 0, str, -1, wstr, len);
    return wstr;
}

// ===========================================================================
// Chuyển đổi chuỗi UTF-16 LE sang ANSI (UTF-8)
// ===========================================================================
char* WCharToChar(const wchar_t* wstr) {
    if (!wstr) return NULL;
    int len = WideCharToMultiByte(CP_UTF8, 0, wstr, -1, NULL, 0, NULL, NULL);
    if (len == 0) return NULL;
    char* str = (char*)malloc(len);
    if (!str) return NULL;
    WideCharToMultiByte(CP_UTF8, 0, wstr, -1, str, len, NULL, NULL);
    return str;
}

// ===========================================================================
// Kiểm tra đầu vào: trả về NULL nếu rỗng
// ===========================================================================
char* ValidateInput(char* input) {
    if (input == NULL) return NULL;
    if (strlen(input) == 0) return NULL;
    return input;
}

// ===========================================================================
// Tìm tên Domain Controller (DC) hiện tại
// ===========================================================================
char* GetDCHostName() {
    PDOMAIN_CONTROLLER_INFOA pdcInfo = NULL;
    char* dcHostname = NULL;

    DWORD dwRet = DsGetDcNameA(NULL, NULL, NULL, NULL, 0, &pdcInfo);

    if (dwRet == 0 && pdcInfo) {
        char* dcName = pdcInfo->DomainControllerName;
        if (dcName && dcName[0] == '\\' && dcName[1] == '\\') {
            dcName += 2;
        }
        if (dcName) {
            size_t len = strlen(dcName) + 1;
            dcHostname = (char*)malloc(len);
            if (dcHostname) {
                strcpy_s(dcHostname, len, dcName);
            }
        }
        NetApiBufferFree(pdcInfo);
    }
    else {
        fprintf(stderr, "[-] Failed to identify DC. Are we domain joined? (Error: %lu)\n", dwRet);
    }
    return dcHostname;
}

// ===========================================================================
// Xây dựng default naming context từ tên DC
// ===========================================================================
char* BuildDefaultNamingContextFromDC(const char* dcHostname) {
    if (!dcHostname || strlen(dcHostname) == 0) return NULL;
    const char* domainStart = strchr(dcHostname, '.');
    if (!domainStart || *(domainStart + 1) == '\0') return NULL;
    domainStart++;

    int dotCount = 0;
    const char* p = domainStart;
    while (*p) if (*p++ == '.') dotCount++;

    size_t domainLen = strlen(domainStart);
    size_t bufferSize = domainLen + (dotCount + 1) * 3 + dotCount + 1;
    char* defaultNC = (char*)malloc(bufferSize);
    if (!defaultNC) return NULL;

    char* writePos = defaultNC;
    const char* readPos = domainStart;
    BOOL first = TRUE;
    while (*readPos) {
        if (!first) *writePos++ = ',';
        first = FALSE;
        *writePos++ = 'D';
        *writePos++ = 'C';
        *writePos++ = '=';
        while (*readPos && *readPos != '.') *writePos++ = *readPos++;
        if (*readPos == '.') readPos++;
    }
    *writePos = '\0';
    return defaultNC;
}

// ===========================================================================
// Khởi tạo kết nối LDAP (hỗ trợ LDAP và LDAPS) - Dùng ANSI version
// ===========================================================================
LDAP* InitializeLDAPConnection(const char* dcAddress, BOOL useLdaps, char** outDcHostname) {
    LDAP* pLdap = NULL;
    ULONG result;
    int port = useLdaps ? LDAP_SSL_PORT : LDAP_PORT;
    char* discoveredDC = NULL;
    char* targetDC = NULL;

    if (!dcAddress || strlen(dcAddress) == 0) {
        discoveredDC = GetDCHostName();
        if (!discoveredDC) {
            fprintf(stderr, "[-] Failed to discover DC\n");
            return NULL;
        }
        targetDC = discoveredDC;
        printf("[*] Discovered DC: %s\n", targetDC);
    }
    else {
        targetDC = (char*)dcAddress;
    }

    if (outDcHostname) {
        size_t len = strlen(targetDC) + 1;
        *outDcHostname = (char*)malloc(len);
        if (*outDcHostname) {
            strcpy_s(*outDcHostname, len, targetDC);
        }
    }

    pLdap = ldap_initA(targetDC, port);
    if (!pLdap) {
        fprintf(stderr, "[-] Failed to initialize LDAP connection on port %d\n", port);
        if (discoveredDC) free(discoveredDC);
        return NULL;
    }

    ULONG version = LDAP_VERSION3;
    result = ldap_set_option(pLdap, LDAP_OPT_VERSION, (void*)&version);
    if (result != LDAP_SUCCESS) {
        fprintf(stderr, "[-] Failed to set LDAP version: %lu\n", result);
        ldap_unbind_s(pLdap);
        if (discoveredDC) free(discoveredDC);
        return NULL;
    }

    if (useLdaps) {
        result = ldap_set_option(pLdap, LDAP_OPT_SSL, LDAP_OPT_ON);
        if (result != LDAP_SUCCESS) {
            fprintf(stderr, "[-] Failed to enable SSL: %lu\n", result);
            ldap_unbind_s(pLdap);
            if (discoveredDC) free(discoveredDC);
            return NULL;
        }
        result = ldap_set_option(pLdap, LDAP_OPT_SERVER_CERTIFICATE, (void*)&ServerCertCallback);
        if (result != LDAP_SUCCESS) {
            fprintf(stderr, "[-] Failed to set certificate callback: %lu\n", result);
        }
    }
    else {
        void* value = LDAP_OPT_ON;
        result = ldap_set_option(pLdap, LDAP_OPT_SIGN, &value);
        if (result != LDAP_SUCCESS)
            fprintf(stderr, "[!] Warning: Failed to enable LDAP signing: %lu\n", result);
        result = ldap_set_option(pLdap, LDAP_OPT_ENCRYPT, &value);
        if (result != LDAP_SUCCESS)
            fprintf(stderr, "[!] Warning: Failed to enable LDAP encryption: %lu\n", result);
    }

    result = ldap_bind_s(pLdap, NULL, NULL, LDAP_AUTH_NEGOTIATE);
    if (result != LDAP_SUCCESS) {
        fprintf(stderr, "[-] Failed to bind to LDAP\n");
        PrintLdapError("Bind", result);
        ldap_unbind_s(pLdap);
        if (discoveredDC) free(discoveredDC);
        return NULL;
    }

    if (discoveredDC) free(discoveredDC);
    return pLdap;
}

// ===========================================================================
// Lấy default naming context từ rootDSE - Dùng ANSI
// ===========================================================================
char* GetDefaultNamingContext(LDAP* ld, const char* dcHostname) {
    if (!ld) return NULL;

    if (dcHostname && strlen(dcHostname) > 0) {
        char* nc = BuildDefaultNamingContextFromDC(dcHostname);
        if (nc) {
            printf("[+] Default naming context: %s\n", nc);
            return nc;
        }
    }

    LDAPMessage* searchResult = NULL;
    char* attrs[] = { (char*)"defaultNamingContext", NULL };
    ULONG result = ldap_search_sA(ld, (char*)"", LDAP_SCOPE_BASE, (char*)"(objectClass=*)", attrs, 0, &searchResult);
    if (result != LDAP_SUCCESS) {
        fprintf(stderr, "[-] Failed to query rootDSE\n");
        return NULL;
    }

    LDAPMessage* entry = ldap_first_entry(ld, searchResult);
    if (!entry) {
        ldap_msgfree(searchResult);
        return NULL;
    }

    char** values = ldap_get_valuesA(ld, entry, (char*)"defaultNamingContext");
    char* defaultNC = NULL;
    if (values && values[0]) {
        size_t len = strlen(values[0]) + 1;
        defaultNC = (char*)malloc(len);
        if (defaultNC) {
            strcpy_s(defaultNC, len, values[0]);
        }
        ldap_value_freeA(values);
    }

    ldap_msgfree(searchResult);
    return defaultNC;
}

// ===========================================================================
// Tìm DN của đối tượng theo sAMAccountName - Dùng ANSI
// ===========================================================================
char* FindObjectDN(LDAP* ld, const char* samAccountName, const char* searchBase) {
    if (!ld || !samAccountName) return NULL;

    char filter[512];
    snprintf(filter, sizeof(filter), "(sAMAccountName=%s)", samAccountName);

    char* attrs[] = { (char*)"distinguishedName", NULL };
    LDAPMessage* searchResult = NULL;
    ULONG result = ldap_search_sA(ld, (char*)searchBase, LDAP_SCOPE_SUBTREE, filter, attrs, 0, &searchResult);
    if (result != LDAP_SUCCESS) {
        fprintf(stderr, "[-] Failed to search for object '%s'\n", samAccountName);
        return NULL;
    }

    LDAPMessage* entry = ldap_first_entry(ld, searchResult);
    if (!entry) {
        fprintf(stderr, "[-] Object '%s' not found\n", samAccountName);
        ldap_msgfree(searchResult);
        return NULL;
    }

    char** values = ldap_get_valuesA(ld, entry, (char*)"distinguishedName");
    char* objectDN = NULL;
    if (values && values[0]) {
        size_t len = strlen(values[0]) + 1;
        objectDN = (char*)malloc(len);
        if (objectDN) {
            strcpy_s(objectDN, len, values[0]);
        }
        ldap_value_freeA(values);
    }

    ldap_msgfree(searchResult);
    return objectDN;
}

// ===========================================================================
// In lỗi LDAP
// ===========================================================================
void PrintLdapError(const char* context, ULONG ldapError) {
    char* msg = ldap_err2stringA(ldapError);
    if (msg)
        fprintf(stderr, "[-] %s - LDAP Error (0x%x): %s\n", context, ldapError, msg);
    else
        fprintf(stderr, "[-] %s - LDAP Error: 0x%x\n", context, ldapError);
}

// ===========================================================================
// Mã hóa mật khẩu thành UTF‑16 LE có dấu ngoặc kép
// ===========================================================================
BERVAL* EncodePassword(const char* password) {
    if (!password || strlen(password) == 0) return NULL;

    size_t passLen = strlen(password);
    char* quoted = (char*)malloc(passLen + 3);
    if (!quoted) return NULL;
    quoted[0] = '"';
    memcpy(quoted + 1, password, passLen);
    quoted[passLen + 1] = '"';
    quoted[passLen + 2] = '\0';

    int wideLen = MultiByteToWideChar(CP_UTF8, 0, quoted, -1, NULL, 0);
    if (wideLen == 0) { free(quoted); return NULL; }

    wchar_t* widePass = (wchar_t*)malloc(wideLen * sizeof(wchar_t));
    if (!widePass) { free(quoted); return NULL; }
    MultiByteToWideChar(CP_UTF8, 0, quoted, -1, widePass, wideLen);
    free(quoted);

    BERVAL* berval = (BERVAL*)malloc(sizeof(BERVAL));
    if (!berval) { free(widePass); return NULL; }
    berval->bv_len = (wideLen - 1) * sizeof(wchar_t);
    berval->bv_val = (char*)widePass;

    return berval;
}

// ===========================================================================
// Dọn dẹp kết nối LDAP
// ===========================================================================
void CleanupLDAP(LDAP* ld) {
    if (ld) ldap_unbind_s(ld);
}

// ===========================================================================
// Xây dựng control SD_FLAGS
// ===========================================================================
LDAPControlA* BuildSDFlagsControl(DWORD sdFlags, char* buffer, struct berval* bervalStorage) {
    if (!buffer || !bervalStorage) return NULL;
    static LDAPControlA sdFlagsControl;
    int pos = 0;

    buffer[pos++] = 0x30;
    int seqLenPos = pos++;
    buffer[pos++] = 0x02;
    buffer[pos++] = 0x01;
    buffer[pos++] = (char)(sdFlags & 0xFF);
    buffer[seqLenPos] = (char)(pos - seqLenPos - 1);

    bervalStorage->bv_len = pos;
    bervalStorage->bv_val = buffer;

    sdFlagsControl.ldctl_oid = (char*)LDAP_SERVER_SD_FLAGS_OID;
    sdFlagsControl.ldctl_value = *bervalStorage;
    sdFlagsControl.ldctl_iscritical = TRUE;

    return &sdFlagsControl;
}

// ===========================================================================
// Định dạng GUID nhị phân
// ===========================================================================
void FormatGUID(BYTE* guidBytes, char* output) {
    sprintf_s(output, 256,
        "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        guidBytes[3], guidBytes[2], guidBytes[1], guidBytes[0],
        guidBytes[5], guidBytes[4],
        guidBytes[7], guidBytes[6],
        guidBytes[8], guidBytes[9],
        guidBytes[10], guidBytes[11], guidBytes[12], guidBytes[13], guidBytes[14], guidBytes[15]);
}

// ===========================================================================
// Định dạng SID nhị phân
// ===========================================================================
void FormatSID(BYTE* sidBytes, int length, char* output) {
    if (length < 8) {
        sprintf_s(output, 256, "(invalid SID)");
        return;
    }
    BYTE revision = sidBytes[0];
    BYTE subAuthCount = sidBytes[1];
    unsigned long long authority = 0;
    for (int i = 0; i < 6; i++)
        authority = (authority << 8) | sidBytes[2 + i];

    int pos = sprintf_s(output, 256, "S-%d-%llu", revision, authority);
    for (int i = 0; i < subAuthCount && (8 + i * 4 + 3) < length; i++) {
        unsigned long subAuth = (unsigned long)sidBytes[8 + i * 4] |
            ((unsigned long)sidBytes[8 + i * 4 + 1] << 8) |
            ((unsigned long)sidBytes[8 + i * 4 + 2] << 16) |
            ((unsigned long)sidBytes[8 + i * 4 + 3] << 24);
        pos += sprintf_s(output + pos, 256 - pos, "-%lu", subAuth);
    }
}

// ===========================================================================
// Xây dựng danh sách thuộc tính
// ===========================================================================
int BuildAttributeList(char* attributesStr, char** defaultAttrs, int defaultCount,
    char** attrs, int maxAttrs) {
    int count = 0;
    attrs[count++] = (char*)"sAMAccountName";

    if (attributesStr && strlen(attributesStr) > 0) {
        char* nextToken = NULL;
        char* token = strtok_s(attributesStr, ",", &nextToken);
        while (token != NULL && count < (maxAttrs - 1)) {
            while (*token == ' ') token++;
            if (_stricmp(token, "sAMAccountName") != 0)
                attrs[count++] = token;
            token = strtok_s(NULL, ",", &nextToken);
        }
    }
    else if (defaultAttrs) {
        for (int i = 0; i < defaultCount && count < (maxAttrs - 1); i++)
            attrs[count++] = defaultAttrs[i];
    }

    attrs[count] = NULL;
    return count;
}

// ===========================================================================
// Hiển thị giá trị thuộc tính - Dùng ANSI
// ===========================================================================
void DisplayAttributeValue(LDAP* ld, LDAPMessage* entry, const char* attrName) {
    BOOL isBinary = (_stricmp(attrName, "objectGUID") == 0 ||
        _stricmp(attrName, "objectSid") == 0 ||
        _stricmp(attrName, "objectSID") == 0 ||
        _stricmp(attrName, "ntSecurityDescriptor") == 0);

    if (isBinary) {
        struct berval** bvalues = ldap_get_values_len(ld, entry, (char*)attrName);
        if (bvalues && bvalues[0]) {
            for (int j = 0; bvalues[j] != NULL; j++) {
                char formatted[256];
                if (_stricmp(attrName, "objectGUID") == 0) {
                    FormatGUID((BYTE*)bvalues[j]->bv_val, formatted);
                    printf("%s: %s\n", attrName, formatted);
                }
                else if (_stricmp(attrName, "objectSid") == 0 ||
                    _stricmp(attrName, "objectSID") == 0) {
                    FormatSID((BYTE*)bvalues[j]->bv_val, bvalues[j]->bv_len, formatted);
                    printf("%s: %s\n", attrName, formatted);
                }
                else if (_stricmp(attrName, "ntSecurityDescriptor") == 0) {
                    LPSTR sddl = NULL;
                    ULONG sddlLen = 0;
                    if (ConvertSecurityDescriptorToStringSecurityDescriptorA(
                        (PSECURITY_DESCRIPTOR)bvalues[j]->bv_val,
                        1,
                        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
                        DACL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION,
                        &sddl, &sddlLen)) {
                        printf("%s: %s\n", attrName, sddl);
                        LocalFree(sddl);
                    }
                    else {
                        int displayLen = bvalues[j]->bv_len < 32 ? bvalues[j]->bv_len : 32;
                        char hex[256] = { 0 };
                        int pos = 0;
                        for (int k = 0; k < displayLen && pos < sizeof(hex) - 3; k++)
                            pos += snprintf(hex + pos, sizeof(hex) - pos, "%02x",
                                (BYTE)bvalues[j]->bv_val[k]);
                        if (bvalues[j]->bv_len > displayLen)
                            snprintf(hex + pos, sizeof(hex) - pos, "... (%d bytes total)",
                                bvalues[j]->bv_len);
                        printf("%s: %s\n", attrName, hex);
                    }
                }
            }
            ldap_value_free_len(bvalues);
        }
        else {
            printf("%s: <not found>\n", attrName);
        }
    }
    else {
        char** values = ldap_get_valuesA(ld, entry, (char*)attrName);
        if (values && values[0]) {
            printf("%s: %s\n", attrName, values[0]);
            for (int j = 1; values[j] != NULL; j++)
                printf("%s: %s\n", attrName, values[j]);
            ldap_value_freeA(values);
        }
        else {
            printf("%s: <not found>\n", attrName);
        }
    }
}