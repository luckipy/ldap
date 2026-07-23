// get_attribute.cpp - Query LDAP attributes
#define _CRT_SECURE_NO_WARNINGS

#undef UNICODE
#undef _UNICODE
#define _MBCS

#include <windows.h>
#include <winldap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sddl.h>
#include <aclapi.h>

#include "ldap_common.h"
#include "acl_common.h"

// ----------------------------------------------------------------------------
// Hàm hiển thị attribute (xử lý đúng binary data)
// ----------------------------------------------------------------------------

// fulll
//void DisplayAttribute(LDAP* ld, LDAPMessage* entry, const char* attrName) {
//    if (!ld || !entry || !attrName) {
//        printf("%s: <invalid>\n", attrName ? attrName : "NULL");
//        return;
//    }
//
//    // Kiểm tra binary attributes
//    BOOL isBinary = (_stricmp(attrName, "objectGUID") == 0 ||
//        _stricmp(attrName, "objectSid") == 0 ||
//        _stricmp(attrName, "objectSID") == 0 ||
//        _stricmp(attrName, "ntSecurityDescriptor") == 0);
//
//    if (isBinary) {
//        // Sử dụng ldap_get_values_len cho binary
//        struct berval** bvalues = ldap_get_values_len(ld, entry, (char*)attrName);
//
//        if (bvalues && bvalues[0]) {
//            if (_stricmp(attrName, "ntSecurityDescriptor") == 0) {
//                // SỬ DỤNG ACL_COMMON ĐỂ HIỂN THỊ CHI TIẾT
//                PSD_INFO sdInfo = ParseSecurityDescriptor(
//                    (BYTE*)bvalues[0]->bv_val,
//                    bvalues[0]->bv_len
//                );
//
//                if (sdInfo) {
//                    // Hiển thị chi tiết Security Descriptor
//                    printf("\n%s (Detailed Security Descriptor):\n", attrName);
//                    printf("========================================\n");
//
//                    // Hiển thị Owner
//                    if (sdInfo->OwnerSid) {
//                        printf("[*] Owner SID: %s\n", sdInfo->OwnerSid);
//                    }
//
//                    // Hiển thị Group
//                    if (sdInfo->GroupSid) {
//                        printf("[*] Group SID: %s\n", sdInfo->GroupSid);
//                    }
//
//                    // Hiển thị Control Flags
//                    printf("[*] Control Flags: 0x%04x\n", sdInfo->ControlFlags);
//                    if (sdInfo->ControlFlags & SE_DACL_PROTECTED) {
//                        printf("    - DACL is protected (inheritance blocked)\n");
//                    }
//                    if (sdInfo->ControlFlags & SE_SACL_PROTECTED) {
//                        printf("    - SACL is protected\n");
//                    }
//
//                    // Hiển thị DACL
//                    printf("\n[*] DACL (Discretionary Access Control List):\n");
//                    if (!sdInfo->HasDacl) {
//                        printf("    No DACL present (NULL DACL - everyone has full access!)\n");
//                    }
//                    else if (sdInfo->DaclAceCount == 0) {
//                        printf("    Empty DACL (no one has access)\n");
//                    }
//                    else {
//                        printf("    %d ACE(s):\n", sdInfo->DaclAceCount);
//                        for (DWORD i = 0; i < sdInfo->DaclAceCount; i++) {
//                            PrintAceInfo(&sdInfo->DaclAces[i], i, NULL, NULL);
//                        }
//                    }
//
//                    // Hiển thị SACL nếu có
//                    if (sdInfo->HasSacl && sdInfo->SaclAceCount > 0) {
//                        printf("\n[*] SACL (System Access Control List):\n");
//                        printf("    %d ACE(s):\n", sdInfo->SaclAceCount);
//                        for (DWORD i = 0; i < sdInfo->SaclAceCount; i++) {
//                            PrintAceInfo(&sdInfo->SaclAces[i], i, NULL, NULL);
//                        }
//                    }
//
//                    printf("========================================\n");
//
//                    // Giải phóng bộ nhớ
//                    FreeSecurityDescriptorInfo(sdInfo);
//                }
//                else {
//                    // Fallback: hiển thị SDDL nếu parse thất bại
//                    LPSTR sddlString = NULL;
//                    ULONG sddlLen = 0;
//
//                    if (ConvertSecurityDescriptorToStringSecurityDescriptorA(
//                        (PSECURITY_DESCRIPTOR)bvalues[0]->bv_val,
//                        1,
//                        OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
//                        DACL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION,
//                        &sddlString,
//                        &sddlLen)) {
//                        printf("%s (SDDL): %s\n", attrName, sddlString);
//                        LocalFree(sddlString);
//                    }
//                    else {
//                        // Fallback hex
//                        printf("%s (hex, %d bytes): ", attrName, bvalues[0]->bv_len);
//                        int displayLen = bvalues[0]->bv_len < 32 ? bvalues[0]->bv_len : 32;
//                        for (int i = 0; i < displayLen; i++) {
//                            printf("%02x", (BYTE)bvalues[0]->bv_val[i]);
//                        }
//                        if (bvalues[0]->bv_len > 32) printf("...");
//                        printf("\n");
//                    }
//                }
//            }
//            else if (_stricmp(attrName, "objectGUID") == 0) {
//                if (bvalues[0]->bv_len >= 16) {
//                    char guidStr[64];
//                    FormatGUID((BYTE*)bvalues[0]->bv_val, guidStr);
//                    printf("%s: %s\n", attrName, guidStr);
//                }
//                else {
//                    printf("%s: <invalid GUID length: %d>\n", attrName, bvalues[0]->bv_len);
//                }
//            }
//            else if (_stricmp(attrName, "objectSid") == 0 ||
//                _stricmp(attrName, "objectSID") == 0) {
//                if (bvalues[0]->bv_len >= 8) {
//                    char sidStr[256];
//                    FormatSID((BYTE*)bvalues[0]->bv_val, bvalues[0]->bv_len, sidStr);
//                    printf("%s: %s\n", attrName, sidStr);
//                }
//                else {
//                    printf("%s: <invalid SID length: %d>\n", attrName, bvalues[0]->bv_len);
//                }
//            }
//            ldap_value_free_len(bvalues);
//        }
//        else {
//            printf("%s: <not found>\n", attrName);
//        }
//    }
//    else {
//        // String attributes
//        char** values = ldap_get_valuesA(ld, entry, (char*)attrName);
//        if (values && values[0]) {
//            printf("%s: %s\n", attrName, values[0]);
//            for (int j = 1; values[j] != NULL; j++) {
//                printf("%s: %s\n", attrName, values[j]);
//            }
//            ldap_value_freeA(values);
//        }
//        else {
//            printf("%s: <not found>\n", attrName);
//        }
//    }
////}


// simple
void DisplayAttribute(LDAP* ld, LDAPMessage* entry, const char* attrName) {
    if (!ld || !entry || !attrName) {
        printf("%s: <invalid>\n", attrName ? attrName : "NULL");
        return;
    }

    BOOL isBinary = (_stricmp(attrName, "objectGUID") == 0 ||
        _stricmp(attrName, "objectSid") == 0 ||
        _stricmp(attrName, "objectSID") == 0 ||
        _stricmp(attrName, "ntSecurityDescriptor") == 0);

    if (isBinary) {
        struct berval** bvalues = ldap_get_values_len(ld, entry, (char*)attrName);

        if (bvalues && bvalues[0]) {
            if (_stricmp(attrName, "ntSecurityDescriptor") == 0) {
                // Hiển thị SDDL trước
                LPSTR sddlString = NULL;
                ULONG sddlLen = 0;

                if (ConvertSecurityDescriptorToStringSecurityDescriptorA(
                    (PSECURITY_DESCRIPTOR)bvalues[0]->bv_val,
                    1,
                    OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION |
                    DACL_SECURITY_INFORMATION | SACL_SECURITY_INFORMATION,
                    &sddlString,
                    &sddlLen)) {
                    printf("%s (SDDL): %s\n", attrName, sddlString);
                    LocalFree(sddlString);
                }

                // Sau đó hiển thị chi tiết bằng ParseSecurityDescriptor
                PSD_INFO sdInfo = ParseSecurityDescriptor(
                    (BYTE*)bvalues[0]->bv_val,
                    bvalues[0]->bv_len
                );

                if (sdInfo) {
                    printf("\n%s (Detailed):\n", attrName);
                    printf("  Owner: %s\n", sdInfo->OwnerSid ? sdInfo->OwnerSid : "N/A");
                    printf("  Group: %s\n", sdInfo->GroupSid ? sdInfo->GroupSid : "N/A");
                    printf("  DACL ACE Count: %d\n", sdInfo->DaclAceCount);
                    printf("  SACL ACE Count: %d\n", sdInfo->SaclAceCount);
                    FreeSecurityDescriptorInfo(sdInfo);
                }
            }
            else if (_stricmp(attrName, "objectGUID") == 0) {
                if (bvalues[0]->bv_len >= 16) {
                    char guidStr[64];
                    FormatGUID((BYTE*)bvalues[0]->bv_val, guidStr);
                    printf("%s: %s\n", attrName, guidStr);
                }
                else {
                    printf("%s: <invalid GUID length: %d>\n", attrName, bvalues[0]->bv_len);
                }
            }
            else if (_stricmp(attrName, "objectSid") == 0 ||
                _stricmp(attrName, "objectSID") == 0) {
                if (bvalues[0]->bv_len >= 8) {
                    char sidStr[256];
                    FormatSID((BYTE*)bvalues[0]->bv_val, bvalues[0]->bv_len, sidStr);
                    printf("%s: %s\n", attrName, sidStr);
                }
                else {
                    printf("%s: <invalid SID length: %d>\n", attrName, bvalues[0]->bv_len);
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
            for (int j = 1; values[j] != NULL; j++) {
                printf("%s: %s\n", attrName, values[j]);
            }
            ldap_value_freeA(values);
        }
        else {
            printf("%s: <not found>\n", attrName);
        }
    }
}

// ----------------------------------------------------------------------------
// Hàm xử lý chính
// ----------------------------------------------------------------------------
void PerformQuery(const char* targetIdentifier,
    BOOL isTargetDN,
    const char* attributesStr,
    const char* searchOu,
    const char* dcAddress,
    BOOL useLdaps)
{
    if (!targetIdentifier || strlen(targetIdentifier) == 0) {
        fprintf(stderr, "[-] Target identifier is required\n");
        return;
    }
    if (!attributesStr || strlen(attributesStr) == 0) {
        fprintf(stderr, "[-] Attributes list is required\n");
        return;
    }

    // Khởi tạo kết nối LDAP
    char* dcHostname = NULL;
    LDAP* ld = InitializeLDAPConnection(dcAddress, useLdaps, &dcHostname);
    if (!ld) {
        fprintf(stderr, "[-] Failed to initialize LDAP connection\n");
        return;
    }

    // Lấy default naming context
    char* defaultNC = NULL;
    if (!isTargetDN) {
        defaultNC = GetDefaultNamingContext(ld, dcHostname);
        if (!defaultNC) {
            fprintf(stderr, "[-] Failed to get default naming context\n");
            if (dcHostname) free(dcHostname);
            CleanupLDAP(ld);
            return;
        }
    }

    // Phân giải DN
    char* targetDN = NULL;
    if (isTargetDN) {
        targetDN = _strdup(targetIdentifier);
    }
    else {
        const char* searchBase = (searchOu && strlen(searchOu) > 0) ? searchOu : defaultNC;
        targetDN = FindObjectDN(ld, targetIdentifier, searchBase);
        if (!targetDN) {
            fprintf(stderr, "[-] Target '%s' not found\n", targetIdentifier);
            if (defaultNC) free(defaultNC);
            if (dcHostname) free(dcHostname);
            CleanupLDAP(ld);
            return;
        }
    }

    // Xây dựng danh sách thuộc tính
    char* attrs[64];
    char* attrsCopy = _strdup(attributesStr);
    int attrCount = BuildAttributeList(attrsCopy, NULL, 0, attrs, 64);
    free(attrsCopy);

    // Kiểm tra có cần SD_FLAGS không
    BOOL needSDFlags = FALSE;
    for (int i = 0; i < attrCount; i++) {
        if (_stricmp(attrs[i], "ntSecurityDescriptor") == 0) {
            needSDFlags = TRUE;
            break;
        }
    }

    LDAPMessage* searchResult = NULL;
    ULONG result;

    if (needSDFlags) {
        // Tạo SD_FLAGS control
        DWORD sdFlags = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        char sdFlagsBuffer[10];
        struct berval sdFlagsValue;
        LDAPControlA* sdFlagsControl = BuildSDFlagsControl(sdFlags, sdFlagsBuffer, &sdFlagsValue);

        if (!sdFlagsControl) {
            fprintf(stderr, "[-] Failed to build SD_FLAGS control\n");
            free(targetDN);
            if (defaultNC) free(defaultNC);
            if (dcHostname) free(dcHostname);
            CleanupLDAP(ld);
            return;
        }

        LDAPControlA* serverControls[] = { sdFlagsControl, NULL };

        result = ldap_search_ext_s(
            ld,
            targetDN,
            LDAP_SCOPE_BASE,
            (char*)"(objectClass=*)",
            attrs,
            0,
            serverControls,
            NULL,
            NULL,
            0,
            &searchResult
        );
    }
    else {
        result = ldap_search_sA(
            ld,
            targetDN,
            LDAP_SCOPE_BASE,
            (char*)"(objectClass=*)",
            attrs,
            0,
            &searchResult
        );
    }

    if (result != LDAP_SUCCESS) {
        fprintf(stderr, "[-] Failed to query attributes (Error: 0x%x)\n", result);
        PrintLdapError("Query attributes", result);
        free(targetDN);
        if (defaultNC) free(defaultNC);
        if (dcHostname) free(dcHostname);
        CleanupLDAP(ld);
        return;
    }

    // Hiển thị kết quả
    LDAPMessage* entry = ldap_first_entry(ld, searchResult);
    if (entry) {
        printf("==========================================\n");
        for (int i = 0; i < attrCount; i++) {
            DisplayAttribute(ld, entry, attrs[i]);
        }
        printf("==========================================\n");
    }
    else {
        fprintf(stderr, "[-] No entry found\n");
    }

    // Dọn dẹp
    ldap_msgfree(searchResult);
    free(targetDN);
    if (defaultNC) free(defaultNC);
    if (dcHostname) free(dcHostname);
    CleanupLDAP(ld);
}

// ----------------------------------------------------------------------------
// Main
// ----------------------------------------------------------------------------
int main(int argc, char* argv[]) {
    if (argc < 4) {
        fprintf(stderr,
            "Usage: %s <targetIdentifier> <isTargetDN> <attributes> [searchOU] [dcAddress] [useLdaps]\n"
            "Example: %s \"Administrator\" 0 \"sAMAccountName,objectClass\" \"\" \"\" 0\n"
            "Example: %s \"Administrator\" 0 \"sAMAccountName,ntSecurityDescriptor\" \"\" \"\" 0\n",
            argv[0], argv[0], argv[0]);
        return 1;
    }

    const char* targetIdentifier = argv[1];
    BOOL isTargetDN = (atoi(argv[2]) != 0);
    const char* attributesStr = argv[3];
    const char* searchOu = (argc > 4) ? argv[4] : "";
    const char* dcAddress = (argc > 5) ? argv[5] : "";
    BOOL useLdaps = (argc > 6) ? (atoi(argv[6]) != 0) : FALSE;

    PerformQuery(targetIdentifier, isTargetDN, attributesStr, searchOu, dcAddress, useLdaps);
    return 0;
}