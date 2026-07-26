#define _CRT_SECURE_NO_WARNINGS

#undef UNICODE
#undef _UNICODE
#define _MBCS

#include <windows.h>
#include <winldap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "..\\..\\ldap_collection\\ldap_common.h"
#include "..\\..\\ldap_collection\\ldap_common.cpp"


void DisplayUserInfo(LDAP* ld, LDAPMessage* entry, char** attrs, int attrCount, int index) {
    if (!entry) return;

    printf("===================================\n");
    printf("[User #%d]\n", index);
    for (int i = 0; i < attrCount; i++) {
        if (attrs[i] != NULL) {
            DisplayAttributeValue(ld, entry, attrs[i]);
        }
    }
}

void DisplayUsersTable(LDAP* ld, LDAPMessage* searchResult, char** attrs, int attrCount) {
    if (!searchResult) return;

    int userCount = ldap_count_entries(ld, searchResult);
    printf("[+] Found %d user(s):\n\n", userCount);

    BOOL hasSAM = FALSE;
    BOOL hasDN = FALSE;
    for (int i = 0; i < attrCount; i++) {
        if (_stricmp(attrs[i], "sAMAccountName") == 0) hasSAM = TRUE;
        if (_stricmp(attrs[i], "distinguishedName") == 0) hasDN = TRUE;
    }

    if (hasSAM && hasDN) {
        printf("# | sAMAccountName                       | Distinguished Name\n");
        printf("--|--------------------------------------|----------------------------------------\n");

        int index = 0;
        LDAPMessage* entry = ldap_first_entry(ld, searchResult);
        while (entry != NULL) {
            index++;

            char samName[256] = "[Unknown]";
            char** values = ldap_get_valuesA(ld, entry, (char*)"sAMAccountName");
            if (values && values[0]) {
                strncpy_s(samName, sizeof(samName), values[0], _TRUNCATE);
                ldap_value_freeA(values);
            }

            // get distinguishedName
            char dn[512] = "[Unknown]";
            values = ldap_get_valuesA(ld, entry, (char*)"distinguishedName");
            if (values && values[0]) {
                strncpy_s(dn, sizeof(dn), values[0], _TRUNCATE);
                ldap_value_freeA(values);
            }

            printf("%2d | %-36s | %s\n", index, samName, dn);
            entry = ldap_next_entry(ld, entry);
        }
        printf("--|--------------------------------------|----------------------------------------\n");
    }
    else {
        int index = 0;
        LDAPMessage* entry = ldap_first_entry(ld, searchResult);
        while (entry != NULL) {
            index++;
            DisplayUserInfo(ld, entry, attrs, attrCount, index);
            entry = ldap_next_entry(ld, entry);
        }
    }
}

void GetUsers(const char* searchOu,
    const char* dcAddress,
    BOOL useLdaps,
    const char* attributesStr,
    const char* filter)
{
    char* dcHostname = NULL;
    LDAP* ld = InitializeLDAPConnection(dcAddress, useLdaps, &dcHostname);
    if (!ld) {
        fprintf(stderr, "[-] Failed to initialize LDAP connection\n");
        return;
    }

    char* defaultNC = GetDefaultNamingContext(ld, dcHostname);
    if (!defaultNC) {
        fprintf(stderr, "[-] Failed to get default naming context\n");
        if (dcHostname) free(dcHostname);
        CleanupLDAP(ld);
        return;
    }

    const char* searchBase = (searchOu && strlen(searchOu) > 0) ? searchOu : defaultNC;

    char* attrs[64];
    char* defaultAttrs[] = { (char*)"distinguishedName", (char*)"sAMAccountName", (char*)"displayName", (char*)"mail" };

    char* attrsCopy = _strdup(attributesStr);
    int attrCount = BuildAttributeList(attrsCopy, defaultAttrs, 4, attrs, 64);
    free(attrsCopy);

    BOOL needSDFlags = FALSE;
    for (int i = 0; i < attrCount; i++) {
        if (_stricmp(attrs[i], "ntSecurityDescriptor") == 0) {
            needSDFlags = TRUE;
            break;
        }
    }

    char userFilter[512];
    if (filter && strlen(filter) > 0) {
        strncpy_s(userFilter, filter, _TRUNCATE);
    }
    else {
        strcpy_s(userFilter, "(&(objectClass=user)(objectCategory=person))");
    }

    LDAPMessage* searchResult = NULL;
    ULONG result;

    if (needSDFlags) {
        DWORD sdFlags = OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        char sdFlagsBuffer[10];
        struct berval sdFlagsValue;
        LDAPControlA* sdFlagsControl = BuildSDFlagsControl(sdFlags, sdFlagsBuffer, &sdFlagsValue);

        if (!sdFlagsControl) {
            fprintf(stderr, "[-] Failed to build SD_FLAGS control\n");
            free(defaultNC);
            if (dcHostname) free(dcHostname);
            CleanupLDAP(ld);
            return;
        }

        LDAPControlA* serverControls[] = { sdFlagsControl, NULL };

        result = ldap_search_ext_s(
            ld,
            (char*)searchBase,
            LDAP_SCOPE_SUBTREE,
            userFilter,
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
            (char*)searchBase,
            LDAP_SCOPE_SUBTREE,
            userFilter,
            attrs,
            0,
            &searchResult
        );
    }

    if (result != LDAP_SUCCESS) {
        fprintf(stderr, "[-] Failed to search for users\n");
        PrintLdapError("Search users", result);
        free(defaultNC);
        if (dcHostname) free(dcHostname);
        CleanupLDAP(ld);
        return;
    }

    DisplayUsersTable(ld, searchResult, attrs, attrCount);

    ldap_msgfree(searchResult);
    free(defaultNC);
    if (dcHostname) free(dcHostname);
    CleanupLDAP(ld);
}

int main(int argc, char* argv[]) {
    if (argc < 4) {
        fprintf(stderr,
            "Usage: %s <search_ou> <dc_address> <use_ldaps> <attributes> [filter]\n"
            "\n"
            "Arguments:\n"
            "  search_ou    - OU to search in (empty = default NC)\n"
            "  dc_address   - DC address (empty = auto-discover)\n"
            "  use_ldaps    - 1 for LDAPS, 0 for LDAP\n"
            "  attributes   - Comma-separated list of attributes\n"
            "  filter       - (optional) Custom LDAP filter\n"
            "\n"
            "Default attributes: distinguishedName,sAMAccountName,displayName,mail\n"
            "Default filter: (&(objectClass=user)(objectCategory=person))\n"
            "\n"
            "Examples:\n"
            "  %s \"\" \"\" 0 \"sAMAccountName,displayName,mail\"\n"
            "  %s \"OU=Users,DC=pentest,DC=local\" \"\" 0 \"sAMAccountName\"\n"
            "  %s \"\" \"\" 0 \"sAMAccountName,ntSecurityDescriptor\"\n"
            "  %s \"\" \"\" 0 \"sAMAccountName\" \"(&(objectClass=user)(sAMAccountName=a*))\"\n"
            "  %s \"\" \"\" 0 \"sAMAccountName\" \"(&(objectClass=user)(mail=*))\"\n"
            "  %s \"\" \"\" 0 \"sAMAccountName\" \"(&(objectClass=user)(memberOf=CN=Domain Admins,CN=Users,DC=pentest,DC=local))\"\n",
            argv[0], argv[0], argv[0], argv[0], argv[0], argv[0], argv[0]);
        return 1;
    }

    const char* searchOu = argv[1];
    const char* dcAddress = argv[2];
    BOOL useLdaps = (atoi(argv[3]) != 0);
    const char* attributesStr = argv[4];
    const char* filter = (argc > 5) ? argv[5] : NULL;

    GetUsers(searchOu, dcAddress, useLdaps, attributesStr, filter);
    return 0;
}