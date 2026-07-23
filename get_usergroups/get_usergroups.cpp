// get_user_groups.cpp - Liệt kê các group mà user là thành viên (bao gồm primary group)
#define _CRT_SECURE_NO_WARNINGS

#undef UNICODE
#undef _UNICODE
#define _MBCS

#include <windows.h>
#include <winldap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ldap_common.h"
#include "acl_common.h"

// ----------------------------------------------------------------------------
// Lấy tên group từ DN (phần CN=...)
// ----------------------------------------------------------------------------
char* ExtractGroupName(const char* dn) {
    if (!dn) return NULL;

    const char* cnStart = strstr(dn, "CN=");
    if (!cnStart) return NULL;
    cnStart += 3;

    const char* comma = strchr(cnStart, ',');
    size_t len = comma ? (comma - cnStart) : strlen(cnStart);

    char* name = (char*)malloc(len + 1);
    if (name) {
        strncpy_s(name, len + 1, cnStart, len);
        name[len] = '\0';
    }
    return name;
}

// ----------------------------------------------------------------------------
// Lấy Domain SID từ domain DN
// ----------------------------------------------------------------------------
char* GetDomainSidString(LDAP* ld, const char* domainDN) {
    if (!ld || !domainDN) return NULL;

    char* attrs[] = { (char*)"objectSid", NULL };
    LDAPMessage* searchResult = NULL;

    ULONG result = ldap_search_sA(
        ld,
        (char*)domainDN,
        LDAP_SCOPE_BASE,
        (char*)"(objectClass=*)",
        attrs,
        0,
        &searchResult
    );

    if (result != LDAP_SUCCESS) {
        return NULL;
    }

    LDAPMessage* entry = ldap_first_entry(ld, searchResult);
    if (!entry) {
        ldap_msgfree(searchResult);
        return NULL;
    }

    struct berval** bvalues = ldap_get_values_len(ld, entry, (char*)"objectSid");
    if (!bvalues || !bvalues[0]) {
        ldap_msgfree(searchResult);
        return NULL;
    }

    // Chuyển SID sang string
    PSID pSid = (PSID)bvalues[0]->bv_val;
    LPSTR sidStr = NULL;
    if (!ConvertSidToStringSidA(pSid, &sidStr)) {
        ldap_value_free_len(bvalues);
        ldap_msgfree(searchResult);
        return NULL;
    }

    char* resultStr = _strdup(sidStr);
    LocalFree(sidStr);
    ldap_value_free_len(bvalues);
    ldap_msgfree(searchResult);

    return resultStr;
}

// ----------------------------------------------------------------------------
// Tìm group DN từ primaryGroupId
// ----------------------------------------------------------------------------
char* GetPrimaryGroupDN(LDAP* ld, const char* domainDN, const char* domainSid, DWORD primaryGroupId) {
    if (!ld || !domainDN || !domainSid) return NULL;

    // Xây dựng SID của group: domainSid + primaryGroupId
    // Ví dụ: domainSid = S-1-5-21-xxx-xxx-xxx
    // Group SID = S-1-5-21-xxx-xxx-xxx-513 (513 = Domain Users)
    char groupSid[512];
    sprintf_s(groupSid, "%s-%lu", domainSid, primaryGroupId);

    // Tìm group có objectSid = groupSid
    char filter[1024];
    sprintf_s(filter, "(objectSid=%s)", groupSid);

    char* groupAttrs[] = { (char*)"distinguishedName", NULL };
    LDAPMessage* groupResult = NULL;

    ULONG result = ldap_search_sA(
        ld,
        (char*)domainDN,
        LDAP_SCOPE_SUBTREE,
        filter,
        groupAttrs,
        0,
        &groupResult
    );

    if (result != LDAP_SUCCESS) {
        return NULL;
    }

    LDAPMessage* entry = ldap_first_entry(ld, groupResult);
    if (!entry) {
        ldap_msgfree(groupResult);
        return NULL;
    }

    char** values = ldap_get_valuesA(ld, entry, (char*)"distinguishedName");
    char* groupDN = NULL;
    if (values && values[0]) {
        groupDN = _strdup(values[0]);
        ldap_value_freeA(values);
    }

    ldap_msgfree(groupResult);
    return groupDN;
}

// ----------------------------------------------------------------------------
// Hiển thị danh sách groups (bao gồm primary group)
// ----------------------------------------------------------------------------
void DisplayGroupsWithPrimary(char** memberOfValues, const char* primaryGroupDN) {
    if (memberOfValues) {
        int groupCount = 0;
        while (memberOfValues[groupCount] != NULL) {
            groupCount++;
        }

        // Nếu có primary group, cộng thêm 1
        int totalCount = groupCount + (primaryGroupDN ? 1 : 0);

        printf("[+] User is member of %d group(s):\n", totalCount);
        printf("Group Name                              | Group DN\n");
        printf("========================================|========================================\n");

        // In các groups từ memberOf trước
        for (int i = 0; i < groupCount; i++) {
            char* groupName = ExtractGroupName(memberOfValues[i]);
            if (groupName) {
                printf("%-40s | %s\n", groupName, memberOfValues[i]);
                free(groupName);
            }
            else {
                printf("%-40s | %s\n", "[Unknown]", memberOfValues[i]);
            }
        }

        // In primary group (nếu có)
        if (primaryGroupDN) {
            char* primaryName = ExtractGroupName(primaryGroupDN);
            if (primaryName) {
                printf("%-40s | %s (Primary Group)\n", primaryName, primaryGroupDN);
                free(primaryName);
            }
            else {
                printf("%-40s | %s (Primary Group)\n", "[Unknown]", primaryGroupDN);
            }
        }

        printf("========================================|========================================\n");
    }
    else {
        if (primaryGroupDN) {
            char* primaryName = ExtractGroupName(primaryGroupDN);
            printf("[+] User is member of 1 group (primary group):\n");
            printf("Group Name                              | Group DN\n");
            printf("========================================|========================================\n");
            if (primaryName) {
                printf("%-40s | %s (Primary Group)\n", primaryName, primaryGroupDN);
                free(primaryName);
            }
            else {
                printf("%-40s | %s (Primary Group)\n", "[Unknown]", primaryGroupDN);
            }
            printf("========================================|========================================\n");
        }
        else {
            printf("[*] User is not a member of any groups\n");
        }
    }
}

// ----------------------------------------------------------------------------
// Hàm xử lý chính
// ----------------------------------------------------------------------------
void GetUserGroups(const char* userIdentifier,
    BOOL isUserDN,
    const char* searchOu,
    const char* dcAddress,
    BOOL useLdaps)
{
    if (!userIdentifier || strlen(userIdentifier) == 0) {
        fprintf(stderr, "[-] User identifier is required\n");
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
    char* defaultNC = GetDefaultNamingContext(ld, dcHostname);
    if (!defaultNC) {
        fprintf(stderr, "[-] Failed to get default naming context\n");
        if (dcHostname) free(dcHostname);
        CleanupLDAP(ld);
        return;
    }

    // Phân giải DN của user
    char* userDN = NULL;
    if (isUserDN) {
        userDN = _strdup(userIdentifier);
    }
    else {
        const char* searchBase = (searchOu && strlen(searchOu) > 0) ? searchOu : defaultNC;
        userDN = FindObjectDN(ld, userIdentifier, searchBase);
        if (!userDN) {
            fprintf(stderr, "[-] User '%s' not found\n", userIdentifier);
            free(defaultNC);
            if (dcHostname) free(dcHostname);
            CleanupLDAP(ld);
            return;
        }
        printf("[+] User DN: %s\n", userDN);
    }

    // Lấy thông tin user: memberOf và primaryGroupId
    LDAPMessage* searchResult = NULL;
    char* attrs[] = { (char*)"memberOf", (char*)"primaryGroupID", NULL };

    ULONG result = ldap_search_sA(
        ld,
        userDN,
        LDAP_SCOPE_BASE,
        (char*)"(objectClass=*)",
        attrs,
        0,
        &searchResult
    );

    if (result != LDAP_SUCCESS) {
        fprintf(stderr, "[-] Failed to query user groups\n");
        PrintLdapError("Query", result);
        free(userDN);
        free(defaultNC);
        if (dcHostname) free(dcHostname);
        CleanupLDAP(ld);
        return;
    }

    LDAPMessage* entry = ldap_first_entry(ld, searchResult);
    if (entry) {
        // Lấy memberOf
        char** memberOfValues = ldap_get_valuesA(ld, entry, (char*)"memberOf");

        // Lấy primaryGroupId
        char** primaryIdValues = ldap_get_valuesA(ld, entry, (char*)"primaryGroupID");
        char* primaryGroupDN = NULL;
        DWORD primaryGroupId = 0;

        if (primaryIdValues && primaryIdValues[0]) {
            primaryGroupId = atoi(primaryIdValues[0]);
            printf("[DEBUG] primaryGroupId: %lu\n", primaryGroupId);

            // Lấy Domain SID
            char* domainSid = GetDomainSidString(ld, defaultNC);
            if (domainSid) {
                printf("[DEBUG] Domain SID: %s\n", domainSid);

                // Tìm group DN từ primaryGroupId
                primaryGroupDN = GetPrimaryGroupDN(ld, defaultNC, domainSid, primaryGroupId);
                if (primaryGroupDN) {
                    printf("[DEBUG] Primary Group DN: %s\n", primaryGroupDN);
                }
                else {
                    printf("[DEBUG] Could not find primary group DN\n");
                }
                free(domainSid);
            }
            else {
                printf("[DEBUG] Could not get domain SID\n");
            }

            ldap_value_freeA(primaryIdValues);
        }
        else {
            printf("[DEBUG] No primaryGroupId found (user might not have one)\n");
        }

        // Hiển thị kết quả (bao gồm primary group)
        DisplayGroupsWithPrimary(memberOfValues, primaryGroupDN);

        if (memberOfValues) {
            ldap_value_freeA(memberOfValues);
        }
        if (primaryGroupDN) {
            free(primaryGroupDN);
        }
    }

    // Dọn dẹp
    ldap_msgfree(searchResult);
    free(userDN);
    free(defaultNC);
    if (dcHostname) free(dcHostname);
    CleanupLDAP(ld);
}

// ----------------------------------------------------------------------------
// Main
// ----------------------------------------------------------------------------
int main(int argc, char* argv[]) {
    if (argc < 3) {
        fprintf(stderr,
            "Usage: %s <user_identifier> <is_user_dn> [search_ou] [dc_address] [use_ldaps]\n"
            "\n"
            "Arguments:\n"
            "  user_identifier  - sAMAccountName or DN of the user\n"
            "  is_user_dn       - 1 if user_identifier is DN, 0 if it's sAMAccountName\n"
            "  search_ou        - (optional) OU to search in (default: defaultNC)\n"
            "  dc_address       - (optional) DC address (default: auto-discover)\n"
            "  use_ldaps        - (optional) 1 for LDAPS, 0 for LDAP (default: 0)\n"
            "\n"
            "Examples:\n"
            "  %s \"Administrator\" 0\n"
            "  %s \"Administrator\" 0 \"\" \"\" 0\n"
            "  %s \"CN=Administrator,CN=Users,DC=pentest,DC=local\" 1\n"
            "  %s \"test\" 0 \"OU=Users,DC=pentest,DC=local\" \"\" 0\n",
            argv[0], argv[0], argv[0], argv[0], argv[0]);
        return 1;
    }

    const char* userIdentifier = argv[1];
    BOOL isUserDN = (atoi(argv[2]) != 0);
    const char* searchOu = (argc > 3) ? argv[3] : "";
    const char* dcAddress = (argc > 4) ? argv[4] : "";
    BOOL useLdaps = (argc > 5) ? (atoi(argv[5]) != 0) : FALSE;

    GetUserGroups(userIdentifier, isUserDN, searchOu, dcAddress, useLdaps);
    return 0;
}