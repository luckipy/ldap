#define _CRT_SECURE_NO_WARNINGS

#undef UNICODE
#undef _UNICODE
#define _MBCS

#include <windows.h>
#include <winldap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "..\\..\\ldap_collection\\ldap_common.h"
#include "..\\..\\ldap_collection\\ldap_common.cpp"
#include "..\\..\\ldap_collection\\acl_common.h"
#include "..\\..\\ldap_collection\\acl_common.cpp"

void FormatLDAPTime(const char* ldapTime, char* buffer, size_t bufferSize) {
    if (!ldapTime || !buffer) return;

    // LDAP time format: YYYYMMDDHHMMSS.ZZZZ
    // Ex: 20240115143025.0Z
    if (strlen(ldapTime) >= 14) {
        char year[5], month[3], day[3], hour[3], min[3], sec[3];
        strncpy_s(year, ldapTime, 4);
        strncpy_s(month, ldapTime + 4, 2);
        strncpy_s(day, ldapTime + 6, 2);
        strncpy_s(hour, ldapTime + 8, 2);
        strncpy_s(min, ldapTime + 10, 2);
        strncpy_s(sec, ldapTime + 12, 2);

        sprintf_s(buffer, bufferSize, "%s-%s-%s %s:%s:%s", year, month, day, hour, min, sec);
    }
    else {
        strncpy_s(buffer, bufferSize, ldapTime, _TRUNCATE);
    }
}

const char* GetFunctionalityLevelName(DWORD level) {
    switch (level) {
    case 0:  return "Windows 2000";
    case 1:  return "Windows Server 2003";
    case 2:  return "Windows Server 2003 R2";
    case 3:  return "Windows Server 2008";
    case 4:  return "Windows Server 2008 R2";
    case 5:  return "Windows Server 2012";
    case 6:  return "Windows Server 2012 R2";
    case 7:  return "Windows Server 2016";
    case 8:  return "Windows Server 2019";
    case 9:  return "Windows Server 2022";
    default: return "Unknown";
    }
}

void DisplayDomainInfo(LDAP* ld, LDAPMessage* entry, char** attrs) {
    if (!entry) return;

    printf("\n[+] Domain Information:\n");
    printf("=======================\n");

    for (int i = 0; attrs[i] != NULL; i++) {
        char** values = ldap_get_valuesA(ld, entry, attrs[i]);
        if (values && values[0]) {
            // Xử lý đặc biệt cho một số attributes
            if (strcmp(attrs[i], "currentTime") == 0) {
                char timeStr[64];
                FormatLDAPTime(values[0], timeStr, sizeof(timeStr));
                printf("%-35s : %s\n", attrs[i], timeStr);
            }
            else if (strcmp(attrs[i], "forestFunctionality") == 0 ||
                strcmp(attrs[i], "domainFunctionality") == 0 ||
                strcmp(attrs[i], "domainControllerFunctionality") == 0) {
                DWORD level = atoi(values[0]);
                printf("%-35s : %s (%d)\n", attrs[i], GetFunctionalityLevelName(level), level);
            }
            else {
                printf("%-35s : %s\n", attrs[i], values[0]);
            }
            ldap_value_freeA(values);
        }
    }
}

void DisplayObjectCounts(LDAP* ld, const char* searchBase) {
    if (!ld || !searchBase) return;

    printf("\n[+] Object Counts:\n");
    printf("==================\n");

    typedef struct {
        const char* name;
        const char* filter;
        const char* comment;
    } ObjectType;

    ObjectType objectTypes[] = {
        {"Users", "(&(objectClass=user)(objectCategory=person))", ""},
        {"Computers", "(objectClass=computer)", ""},
        {"Groups", "(objectClass=group)", ""},
        {"Organizational Units", "(objectClass=organizationalUnit)", ""},
        {"Domain Controllers", "(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))", ""},
        {"Contacts", "(objectClass=contact)", ""},
        {"Printers", "(objectClass=printQueue)", ""},
        {"Services", "(objectClass=serviceConnectionPoint)", ""},
        {"Registered Devices", "(objectClass=registeredDevice)", ""},
        {NULL, NULL, NULL}
    };

    for (int i = 0; objectTypes[i].name != NULL; i++) {
        LDAPMessage* countResult = NULL;
        ULONG result = ldap_search_sA(
            ld,
            (char*)searchBase,
            LDAP_SCOPE_SUBTREE,
            (char*)objectTypes[i].filter,
            NULL,  // No attributes needed, just count
            1,     // Attribute only
            &countResult
        );

        if (result == LDAP_SUCCESS) {
            int count = ldap_count_entries(ld, countResult);
            printf("%-35s : %d\n", objectTypes[i].name, count);
            ldap_msgfree(countResult);
        }
    }

    printf("\n[+] Organizational Unit Depth:\n");
    printf("===============================\n");

    LDAPMessage* ouResult = NULL;
    char* ouAttrs[] = {
    (char*)"distinguishedName",
    NULL
    };

    ULONG result = ldap_search_sA(
        ld,
        (char*)searchBase,
        LDAP_SCOPE_SUBTREE,
        (char*)"(objectClass=organizationalUnit)",
        ouAttrs,
        0,
        &ouResult
    );

    if (result == LDAP_SUCCESS) {
        int maxDepth = 0;
        int totalOUs = ldap_count_entries(ld, ouResult);

        LDAPMessage* entry = ldap_first_entry(ld, ouResult);
        while (entry != NULL) {
            char** values = ldap_get_valuesA(ld, entry, (char*)"distinguishedName");
            if (values && values[0]) {
                int depth = 0;
                const char* p = values[0];
                while ((p = strstr(p, "OU=")) != NULL) {
                    depth++;
                    p += 3;
                }
                if (depth > maxDepth) maxDepth = depth;
                ldap_value_freeA(values);
            }
            entry = ldap_next_entry(ld, entry);
        }

        printf("%-35s : %d\n", "Total OUs", totalOUs);
        printf("%-35s : %d\n", "Max OU Depth", maxDepth);
        ldap_msgfree(ouResult);
    }
}

void GetDomainInfo(const char* dcAddress, BOOL useLdaps) {
    char* dcHostname = NULL;
    LDAP* ld = InitializeLDAPConnection(dcAddress, useLdaps, &dcHostname);
    if (!ld) {
        fprintf(stderr, "[-] Failed to initialize LDAP connection\n");
        return;
    }

    LDAPMessage* searchResult = NULL;
    char* attrs[] = {
        (char*)"defaultNamingContext",
        (char*)"rootDomainNamingContext",
        (char*)"configurationNamingContext",
        (char*)"schemaNamingContext",
        (char*)"dnsHostName",
        (char*)"serverName",
        (char*)"ldapServiceName",
        (char*)"forestFunctionality",
        (char*)"domainFunctionality",
        (char*)"domainControllerFunctionality",
        (char*)"supportedLDAPVersion",
        (char*)"currentTime",
        (char*)"highestCommittedUSN",
        (char*)"isGlobalCatalogReady",
        (char*)"isSynchronized",
        NULL
    };

    ULONG result = ldap_search_sA(
        ld,
        (char*)"",
        LDAP_SCOPE_BASE,
        (char*)"(objectClass=*)",
        attrs,
        0,
        &searchResult
    );

    if (result != LDAP_SUCCESS) {
        fprintf(stderr, "[-] Failed to query rootDSE\n");
        PrintLdapError("Query rootDSE", result);
        if (dcHostname) free(dcHostname);
        CleanupLDAP(ld);
        return;
    }

    LDAPMessage* entry = ldap_first_entry(ld, searchResult);
    if (entry) {
        DisplayDomainInfo(ld, entry, attrs);
    }

    ldap_msgfree(searchResult);

    char* defaultNC = GetDefaultNamingContext(ld, dcHostname);
    if (defaultNC) {
        DisplayObjectCounts(ld, defaultNC);
        free(defaultNC);
    }

    printf("\n[+] Connection Information:\n");
    printf("===========================\n");
    printf("%-35s : %s\n", "Connected DC", dcHostname ? dcHostname : "Unknown");
    printf("%-35s : %s\n", "LDAPS", useLdaps ? "Yes" : "No");

    char* schemaNC = NULL;
    LDAPMessage* schemaResult = NULL;
    char* schemaAttrs[] = {
    (char*)"schemaNamingContext",
    NULL
    };
    result = ldap_search_sA(
        ld,
        (char*)"",
        LDAP_SCOPE_BASE,
        (char*)"(objectClass=*)",
        schemaAttrs,
        0,
        &schemaResult
    );

    if (result == LDAP_SUCCESS) {
        entry = ldap_first_entry(ld, schemaResult);
        if (entry) {
            char** values = ldap_get_valuesA(ld, entry, (char*)"schemaNamingContext");
            if (values && values[0]) {
                schemaNC = _strdup(values[0]);
                ldap_value_freeA(values);
            }
        }
        ldap_msgfree(schemaResult);
    }

    if (schemaNC) {
        LDAPMessage* schemaVerResult = NULL;
        char* versionAttrs[] = {
            (char*)"objectVersion",
            NULL
        };
        result = ldap_search_sA(
            ld,
            schemaNC,
            LDAP_SCOPE_BASE,
            (char*)"(objectClass=*)",
            versionAttrs,
            0,
            &schemaVerResult
        );

        if (result == LDAP_SUCCESS) {
            entry = ldap_first_entry(ld, schemaVerResult);
            if (entry) {
                char** values = ldap_get_valuesA(ld, entry, (char*)"objectVersion");
                if (values && values[0]) {
                    printf("%-35s : %s\n", "Schema Version", values[0]);
                    ldap_value_freeA(values);
                }
            }
            ldap_msgfree(schemaVerResult);
        }
        free(schemaNC);
    }

    printf("\n");
    if (dcHostname) free(dcHostname);
    CleanupLDAP(ld);
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        fprintf(stderr,
            "Usage: %s <dc_address> [use_ldaps]\n"
            "\n"
            "Arguments:\n"
            "  dc_address    - DC address (empty = auto-discover)\n"
            "  use_ldaps     - (optional) 1 for LDAPS, 0 for LDAP (default: 0)\n"
            "\n"
            "Examples:\n"
            "  %s \"\" 0\n"
            "  %s \"DC2016.pentest.local\" 0\n"
            "  %s \"\" 1\n",
            argv[0], argv[0], argv[0], argv[0]);
        return 1;
    }

    const char* dcAddress = argv[1];
    BOOL useLdaps = (argc > 2) ? (atoi(argv[2]) != 0) : FALSE;

    GetDomainInfo(dcAddress, useLdaps);
    return 0;
}