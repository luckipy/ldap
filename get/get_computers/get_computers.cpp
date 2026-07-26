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
#include "..\\..\\ldap_collection\\acl_common.h"
#include "..\\..\\ldap_collection\\acl_common.cpp"

#define UF_SERVER_TRUST_ACCOUNT  0x00002000  // Domain Controller
#define UF_ACCOUNTDISABLE        0x00000002
#define UF_WORKSTATION_TRUST_ACCOUNT 0x00001000

void DisplayComputerDetails(LDAP* ld, LDAPMessage* entry, char** attrs, int attrCount, int index) {
    if (!entry) return;

    printf("\n===================================\n");
    printf("[Computer #%d]\n", index);
    for (int i = 0; i < attrCount; i++) {
        if (attrs[i] != NULL) {
            DisplayAttributeValue(ld, entry, attrs[i]);
        }
    }
    printf("===================================\n");
}

void DisplayComputersTable(LDAP* ld, LDAPMessage* searchResult, char** attrs, int attrCount) {
    if (!searchResult) return;

    int compCount = ldap_count_entries(ld, searchResult);
    printf("[+] Found %d computer(s):\n\n", compCount);

    BOOL hasDetails = FALSE;
    for (int i = 0; i < attrCount; i++) {
        if (_stricmp(attrs[i], "ntSecurityDescriptor") == 0) {
            hasDetails = TRUE;
            break;
        }
    }
    if (attrCount > 4) hasDetails = TRUE;

    if (hasDetails) {
        int index = 0;
        LDAPMessage* entry = ldap_first_entry(ld, searchResult);
        while (entry != NULL) {
            index++;
            DisplayComputerDetails(ld, entry, attrs, attrCount, index);
            entry = ldap_next_entry(ld, entry);
        }
        return;
    }

    printf("# | Computer Name          | OS                    | DNS Name\n");
    printf("--|------------------------|-----------------------|------------------------\n");

    int index = 0;
    LDAPMessage* entry = ldap_first_entry(ld, searchResult);
    while (entry != NULL) {
        index++;

        char name[256] = "[Unknown]";
        char os[256] = "[Unknown]";
        char dns[256] = "[Unknown]";
        BOOL isDC = FALSE;
        BOOL isEnabled = TRUE;

        // sAMAccountName
        char** values = ldap_get_valuesA(ld, entry, (char*)"sAMAccountName");
        if (values && values[0]) {
            strncpy_s(name, sizeof(name), values[0], _TRUNCATE);
            size_t len = strlen(name);
            if (len > 0 && name[len - 1] == '$') name[len - 1] = '\0';
            ldap_value_freeA(values);
        }

        // operatingSystem
        values = ldap_get_valuesA(ld, entry, (char*)"operatingSystem");
        if (values && values[0]) {
            strncpy_s(os, sizeof(os), values[0], _TRUNCATE);
            ldap_value_freeA(values);
        }

        // dNSHostName
        values = ldap_get_valuesA(ld, entry, (char*)"dNSHostName");
        if (values && values[0]) {
            strncpy_s(dns, sizeof(dns), values[0], _TRUNCATE);
            ldap_value_freeA(values);
        }

        // userAccountControl
        values = ldap_get_valuesA(ld, entry, (char*)"userAccountControl");
        if (values && values[0]) {
            DWORD uac = (DWORD)strtol(values[0], NULL, 10);
            // UF_SERVER_TRUST_ACCOUNT = 0x00002000 – this way to find DC
            isDC = (uac & UF_SERVER_TRUST_ACCOUNT) != 0;
            isEnabled = (uac & UF_ACCOUNTDISABLE) == 0;
            ldap_value_freeA(values);
        }

        char nameDisplay[260];
        if (isDC) {
            sprintf_s(nameDisplay, "%s [DC]", name);
        }
        else if (!isEnabled) {
            sprintf_s(nameDisplay, "%s [Disabled]", name);
        }
        else {
            strcpy_s(nameDisplay, name);
        }

        printf("%2d | %-22s | %-21s | %s\n", index, nameDisplay, os, dns);
        entry = ldap_next_entry(ld, entry);
    }
    printf("--|------------------------|-----------------------|------------------------\n");
}

void DisplayComputerStats(LDAP* ld, LDAPMessage* searchResult) {
    if (!searchResult) return;

    int total = 0, dcs = 0, enabled = 0, disabled = 0;
    int servers = 0, workstations = 0;

    LDAPMessage* entry = ldap_first_entry(ld, searchResult);
    while (entry != NULL) {
        total++;

        char** values = ldap_get_valuesA(ld, entry, (char*)"userAccountControl");
        if (values && values[0]) {
            DWORD uac = (DWORD)strtol(values[0], NULL, 10);
            if (uac & UF_SERVER_TRUST_ACCOUNT) dcs++;
            if (uac & UF_ACCOUNTDISABLE) disabled++;
            else enabled++;
            ldap_value_freeA(values);
        }

        values = ldap_get_valuesA(ld, entry, (char*)"operatingSystem");
        if (values && values[0]) {
            if (strstr(values[0], "Server") != NULL) servers++;
            else workstations++;
            ldap_value_freeA(values);
        }

        entry = ldap_next_entry(ld, entry);
    }

    printf("\n[+] Statistics:\n");
    printf("========================================\n");
    printf("  Total Computers   : %d\n", total);
    printf("  Domain Controllers: %d\n", dcs);
    printf("  Servers           : %d\n", servers);
    printf("  Workstations      : %d\n", workstations);
    printf("  Enabled           : %d\n", enabled);
    printf("  Disabled          : %d\n", disabled);
    printf("========================================\n");
}

void GetComputers(const char* searchOu,
    const char* dcAddress,
    BOOL useLdaps,
    const char* attributesStr,
    const char* filter,
    BOOL showStats)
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

    const char* searchBase;
    if (searchOu && strlen(searchOu) > 0) {
        LDAPMessage* testResult = NULL;
        ULONG test = ldap_search_sA(ld, (char*)searchOu, LDAP_SCOPE_BASE,
            (char*)"(objectClass=*)", NULL, 0, &testResult);
        if (test != LDAP_SUCCESS) {
            fprintf(stderr, "[-] OU '%s' not found, using default NC\n", searchOu);
            searchBase = defaultNC;
        }
        else {
            searchBase = searchOu;
            ldap_msgfree(testResult);
        }
    }
    else {
        searchBase = defaultNC;
    }
    printf("[*] Search Base: %s\n", searchBase);

    char* attrs[64];
    int attrCount = 0;

    const char* required[] = {
        "sAMAccountName",
        "operatingSystem",
        "dNSHostName",
        "userAccountControl",
        "distinguishedName"
    };
    for (int i = 0; i < 5; i++) {
        attrs[attrCount++] = (char*)required[i];
    }

    if (attributesStr && strlen(attributesStr) > 0) {
        char* temp = _strdup(attributesStr);
        char* nextToken = NULL;
        char* token = strtok_s(temp, ",", &nextToken);
        while (token != NULL && attrCount < 63) {
            while (*token == ' ') token++;
            BOOL dup = FALSE;
            for (int i = 0; i < attrCount; i++) {
                if (_stricmp(attrs[i], token) == 0) { dup = TRUE; break; }
            }
            if (!dup) attrs[attrCount++] = token;
            token = strtok_s(NULL, ",", &nextToken);
        }
    }
    attrs[attrCount] = NULL;

    BOOL needSDFlags = FALSE;
    for (int i = 0; i < attrCount; i++) {
        if (_stricmp(attrs[i], "ntSecurityDescriptor") == 0) {
            needSDFlags = TRUE;
            break;
        }
    }

    char computerFilter[512];
    if (filter && strlen(filter) > 0) {
        strncpy_s(computerFilter, filter, _TRUNCATE);
    }
    else {
        strcpy_s(computerFilter, "(objectClass=computer)");
    }
    printf("[*] Filter: %s\n", computerFilter);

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
        result = ldap_search_ext_s(ld, (char*)searchBase, LDAP_SCOPE_SUBTREE,
            computerFilter, attrs, 0,
            serverControls, NULL, NULL, 0, &searchResult);
    }
    else {
        result = ldap_search_sA(ld, (char*)searchBase, LDAP_SCOPE_SUBTREE,
            computerFilter, attrs, 0, &searchResult);
    }

    if (result != LDAP_SUCCESS) {
        fprintf(stderr, "[-] Failed to search for computers\n");
        PrintLdapError("Search computers", result);
        free(defaultNC);
        if (dcHostname) free(dcHostname);
        CleanupLDAP(ld);
        return;
    }

    DisplayComputersTable(ld, searchResult, attrs, attrCount);
    if (showStats) {
        DisplayComputerStats(ld, searchResult);
    }

    ldap_msgfree(searchResult);
    free(defaultNC);
    if (dcHostname) free(dcHostname);
    CleanupLDAP(ld);
}

int main(int argc, char* argv[]) {
    if (argc < 4) {
        fprintf(stderr,
            "Usage: %s <search_ou> <dc_address> <use_ldaps> <attributes> [filter] [show_stats]\n"
            "\n"
            "Default attributes: sAMAccountName, operatingSystem, dNSHostName, userAccountControl, distinguishedName\n"
            "Domain Controller detection based on userAccountControl (UF_SERVER_TRUST_ACCOUNT) – works regardless of OU.\n"
            "\n"
            "Examples:\n"
            "  %s \"\" \"\" 0 \"sAMAccountName,operatingSystem\"\n"
            "  %s \"\" \"\" 0 \"sAMAccountName,ntSecurityDescriptor\"\n"
            "  %s \"\" \"\" 0 \"sAMAccountName,operatingSystem\" \"\" 1\n",
            argv[0], argv[0], argv[0], argv[0]);
        return 1;
    }

    const char* searchOu = argv[1];
    const char* dcAddress = argv[2];
    BOOL useLdaps = (argc > 3) ? (atoi(argv[3]) != 0) : FALSE;
    const char* attributesStr = argv[4];
    const char* filter = (argc > 5) ? argv[5] : NULL;
    BOOL showStats = (argc > 6) ? (atoi(argv[6]) != 0) : FALSE;

    GetComputers(searchOu, dcAddress, useLdaps, attributesStr, filter, showStats);
    return 0;
}