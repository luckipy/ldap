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

typedef struct {
    char* serviceClass;
    char* hostname;
    char* port;
    char* serviceName;
} SPNInfo;

SPNInfo* ParseSPN(const char* spn) {
    if (!spn) return NULL;

    SPNInfo* info = (SPNInfo*)calloc(1, sizeof(SPNInfo));
    if (!info) return NULL;

    char* spnCopy = _strdup(spn);
    if (!spnCopy) {
        free(info);
        return NULL;
    }

    char* token = strtok(spnCopy, "/");
    if (token) {
        info->serviceClass = _strdup(token);
    }

    token = strtok(NULL, "/");
    if (token) {
        char* colonPos = strchr(token, ':');
        if (colonPos) {
            *colonPos = '\0';
            info->hostname = _strdup(token);
            info->port = _strdup(colonPos + 1);
        }
        else {
            info->hostname = _strdup(token);
        }
    }

    free(spnCopy);
    return info;
}

void FreeSPNInfo(SPNInfo* info) {
    if (!info) return;
    free(info->serviceClass);
    free(info->hostname);
    free(info->port);
    free(info->serviceName);
    free(info);
}

const char* GetObjectType(LDAP* ld, LDAPMessage* entry) {
    if (!ld || !entry) return "Unknown";

    char** values = ldap_get_valuesA(ld, entry, (char*)"objectClass");
    if (!values) return "Unknown";

    BOOL isUser = FALSE;
    BOOL isComputer = FALSE;

    for (int i = 0; values[i] != NULL; i++) {
        if (_stricmp(values[i], "computer") == 0) isComputer = TRUE;
        if (_stricmp(values[i], "user") == 0) isUser = TRUE;
    }
    ldap_value_freeA(values);

    if (isComputer) {
        return "Computer Account";
    }

    if (isUser) {
        char** samValues = ldap_get_valuesA(ld, entry, (char*)"sAMAccountName");
        if (samValues && samValues[0]) {
            // krbtgt
            if (_stricmp(samValues[0], "krbtgt") == 0) {
                ldap_value_freeA(samValues);
                return "User (krbtgt)";
            }

            // Admin account
            char** adminValues = ldap_get_valuesA(ld, entry, (char*)"adminCount");
            if (adminValues && adminValues[0] && atoi(adminValues[0]) > 0) {
                ldap_value_freeA(adminValues);
                ldap_value_freeA(samValues);
                return "User (Admin)";
            }
            if (adminValues) ldap_value_freeA(adminValues);

            ldap_value_freeA(samValues);
            return "User Account";
        }
        return "User Account";
    }

    return "Unknown";
}

BOOL IsKerberoastable(LDAP* ld, LDAPMessage* entry) {
    if (!ld || !entry) return FALSE;

    char** values = ldap_get_valuesA(ld, entry, (char*)"objectClass");
    if (!values) return FALSE;

    BOOL isUser = FALSE;
    BOOL isComputer = FALSE;
    for (int i = 0; values[i] != NULL; i++) {
        if (_stricmp(values[i], "user") == 0) isUser = TRUE;
        if (_stricmp(values[i], "computer") == 0) isComputer = TRUE;
    }
    ldap_value_freeA(values);

    if (isComputer) return FALSE;

    char** samValues = ldap_get_valuesA(ld, entry, (char*)"sAMAccountName");
    if (samValues && samValues[0]) {
        if (_stricmp(samValues[0], "krbtgt") == 0) {
            ldap_value_freeA(samValues);
            return FALSE;
        }
        ldap_value_freeA(samValues);
    }

    return isUser;
}

void DisplaySPNs(char** spnValues, int spnCount, LDAP* ld, LDAPMessage* entry, BOOL detailed) {
    if (!spnValues || spnCount == 0) {
        printf("[*] No SPNs configured for this object\n");
        return;
    }

    char* sAMAccountName = NULL;
    char** values = ldap_get_valuesA(ld, entry, (char*)"sAMAccountName");
    if (values && values[0]) {
        sAMAccountName = _strdup(values[0]);
        ldap_value_freeA(values);
    }

    const char* objType = GetObjectType(ld, entry);

    printf("\n[+] Service Principal Names (%d):\n", spnCount);
    printf("    Account: %s (%s)\n", sAMAccountName ? sAMAccountName : "[Unknown]", objType);
    printf("==================================\n");

    if (detailed) {
        printf("# | Service Class    | Hostname               | Port  | Full SPN\n");
        printf("--|------------------|------------------------|-------|----------------------------------------\n");

        for (int i = 0; i < spnCount; i++) {
            SPNInfo* info = ParseSPN(spnValues[i]);

            char serviceClass[32] = "[Unknown]";
            char hostname[64] = "[Unknown]";
            char port[16] = "[None]";

            if (info) {
                if (info->serviceClass) strncpy_s(serviceClass, sizeof(serviceClass), info->serviceClass, _TRUNCATE);
                if (info->hostname) strncpy_s(hostname, sizeof(hostname), info->hostname, _TRUNCATE);
                if (info->port) strncpy_s(port, sizeof(port), info->port, _TRUNCATE);
                FreeSPNInfo(info);
            }

            printf("%2d | %-16s | %-22s | %-5s | %s\n",
                i + 1, serviceClass, hostname, port, spnValues[i]);
        }
        printf("--|------------------|------------------------|-------|----------------------------------------\n");
    }
    else {
        for (int i = 0; i < spnCount; i++) {
            printf("  %d. %s\n", i + 1, spnValues[i]);
        }
        printf("==================================\n");
    }

    if (sAMAccountName) free(sAMAccountName);
}

void AnalyzeSPNsForKerberoasting(char** spnValues, int spnCount, LDAP* ld, LDAPMessage* entry) {
    if (!spnValues || spnCount == 0) return;

    if (!IsKerberoastable(ld, entry)) {
        printf("\n[+] Kerberoasting Analysis:\n");
        printf("===========================\n");
        printf("Account is not Kerberoastable (Computer or krbtgt account)\n");
        printf("===========================\n");
        return;
    }

    char* sAMAccountName = NULL;
    char** values = ldap_get_valuesA(ld, entry, (char*)"sAMAccountName");
    if (values && values[0]) {
        sAMAccountName = _strdup(values[0]);
        ldap_value_freeA(values);
    }

    char* adminCount = NULL;
    values = ldap_get_valuesA(ld, entry, (char*)"adminCount");
    if (values && values[0]) {
        adminCount = _strdup(values[0]);
        ldap_value_freeA(values);
    }

    const char* objType = GetObjectType(ld, entry);

    printf("\n[+] Kerberoasting Analysis:\n");
    printf("===========================\n");
    printf("  Account: %s (%s)\n", sAMAccountName ? sAMAccountName : "[Unknown]", objType);
    if (adminCount && atoi(adminCount) > 0) {
        printf("Admin Count: %s (Admin account!)\n", adminCount);
    }
    printf("This account has SPNs and can be Kerberoasted!\n");

    int vulnerableCount = 0;
    const char* highValueServices[] = {
        "MSSQLSvc", "HTTP", "HTTPS", "LDAP", "CIFS",
        "HOST", "RPC", "TERMSRV", "MSSQL", "MySQL",
        "Oracle", "PostgreSQL", "MongoDB", "Redis",
        "kafka", "zookeeper", "hdfs", "yarn", NULL
    };

    for (int i = 0; i < spnCount; i++) {
        SPNInfo* info = ParseSPN(spnValues[i]);
        if (info && info->serviceClass) {
            for (int j = 0; highValueServices[j] != NULL; j++) {
                if (_stricmp(info->serviceClass, highValueServices[j]) == 0) {
                    vulnerableCount++;
                    printf("[%d] %s (Service: %s) - Potential Kerberoasting target\n",
                        i + 1, spnValues[i], info->serviceClass);
                    break;
                }
            }
        }
        if (info) FreeSPNInfo(info);
    }

    if (vulnerableCount == 0) {
        printf("All SPNs are low-value services\n");
    }
    else {
        printf("\nTotal potential Kerberoasting targets: %d\n", vulnerableCount);
        printf("Use Rubeus or GetUserSPNs.py to request TGS tickets\n");
    }
    printf("===========================\n");

    if (sAMAccountName) free(sAMAccountName);
    if (adminCount) free(adminCount);
}

void ListAllSPNs(LDAP* ld, const char* searchBase, BOOL detailed, BOOL kerberoast) {
    char* attrs[] = {
        (char*)"sAMAccountName",
        (char*)"servicePrincipalName",
        (char*)"objectClass",
        (char*)"adminCount",
        NULL
    };

    char filter[] = "(servicePrincipalName=*)";
    LDAPMessage* searchResult = NULL;

    ULONG result = ldap_search_sA(ld, (char*)searchBase, LDAP_SCOPE_SUBTREE,
        filter, attrs, 0, &searchResult);

    if (result != LDAP_SUCCESS) {
        fprintf(stderr, "[-] Failed to search for SPNs\n");
        PrintLdapError("Search SPNs", result);
        return;
    }

    int totalObjects = ldap_count_entries(ld, searchResult);
    printf("[+] Found %d objects with SPNs\n", totalObjects);

    LDAPMessage* entry = ldap_first_entry(ld, searchResult);
    while (entry != NULL) {
        char** spnValues = ldap_get_valuesA(ld, entry, (char*)"servicePrincipalName");
        if (spnValues) {
            int spnCount = 0;
            while (spnValues[spnCount] != NULL) spnCount++;
            DisplaySPNs(spnValues, spnCount, ld, entry, detailed);
            if (kerberoast) {
                AnalyzeSPNsForKerberoasting(spnValues, spnCount, ld, entry);
            }
            ldap_value_freeA(spnValues);
        }
        entry = ldap_next_entry(ld, entry);
    }

    ldap_msgfree(searchResult);
}

void GetSPNs(const char* targetIdentifier,
    BOOL isTargetDN,
    const char* searchOu,
    const char* dcAddress,
    BOOL useLdaps,
    BOOL detailed,
    BOOL kerberoastAnalysis,
    BOOL listAll)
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

    if (listAll) {
        ListAllSPNs(ld, searchBase, detailed, kerberoastAnalysis);
        free(defaultNC);
        if (dcHostname) free(dcHostname);
        CleanupLDAP(ld);
        return;
    }

    if (!targetIdentifier || strlen(targetIdentifier) == 0) {
        fprintf(stderr, "[-] Target identifier is required when not using --all\n");
        free(defaultNC);
        if (dcHostname) free(dcHostname);
        CleanupLDAP(ld);
        return;
    }

    char* targetDN = NULL;
    if (isTargetDN) {
        LDAPMessage* testResult = NULL;
        ULONG test = ldap_search_sA(ld, (char*)targetIdentifier, LDAP_SCOPE_BASE,
            (char*)"(objectClass=*)", NULL, 0, &testResult);
        if (test != LDAP_SUCCESS) {
            fprintf(stderr, "[-] DN '%s' not found. Please check the DN or use sAMAccountName (is_target_dn=0).\n", targetIdentifier);
            free(defaultNC);
            if (dcHostname) free(dcHostname);
            CleanupLDAP(ld);
            return;
        }
        ldap_msgfree(testResult);
        targetDN = _strdup(targetIdentifier);
    }
    else {
        targetDN = FindObjectDN(ld, targetIdentifier, searchBase);
        if (!targetDN) {
            fprintf(stderr, "[-] Target '%s' not found\n", targetIdentifier);
            free(defaultNC);
            if (dcHostname) free(dcHostname);
            CleanupLDAP(ld);
            return;
        }
        printf("[+] Target DN: %s\n", targetDN);
    }

    LDAPMessage* searchResult = NULL;
    char* attrs[] = { (char*)"servicePrincipalName", (char*)"sAMAccountName",
                      (char*)"objectClass", (char*)"adminCount", NULL };

    ULONG result = ldap_search_sA(ld, targetDN, LDAP_SCOPE_BASE,
        (char*)"(objectClass=*)", attrs, 0, &searchResult);

    if (result != LDAP_SUCCESS) {
        fprintf(stderr, "[-] Failed to query SPNs\n");
        PrintLdapError("Query SPN", result);
        free(targetDN);
        free(defaultNC);
        if (dcHostname) free(dcHostname);
        CleanupLDAP(ld);
        return;
    }

    LDAPMessage* entry = ldap_first_entry(ld, searchResult);
    if (entry) {
        char** values = ldap_get_valuesA(ld, entry, (char*)"servicePrincipalName");
        int spnCount = 0;
        if (values) {
            while (values[spnCount] != NULL) spnCount++;
            DisplaySPNs(values, spnCount, ld, entry, detailed);
            if (kerberoastAnalysis) {
                AnalyzeSPNsForKerberoasting(values, spnCount, ld, entry);
            }
            ldap_value_freeA(values);
        }
        else {
            printf("[*] No SPNs configured for this object\n");
        }
    }

    ldap_msgfree(searchResult);
    free(targetDN);
    free(defaultNC);
    if (dcHostname) free(dcHostname);
    CleanupLDAP(ld);
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        fprintf(stderr,
            "Usage: %s [options]\n"
            "\n"
            "Options:\n"
            "  --all                                  List all SPNs in the domain\n"
            "  --target <identifier> <is_dn>         Target object (sAMAccountName or DN)\n"
            "  --search-ou <OU>                      Search base OU (default: defaultNC)\n"
            "  --dc <address>                        DC address (default: auto-discover)\n"
            "  --ldaps                               Use LDAPS\n"
            "  --detailed                            Show detailed view (default: enabled)\n"
            "  --simple                              Show simple view\n"
            "  --kerberoast                          Perform Kerberoasting analysis\n"
            "\n"
            "Examples:\n"
            "  %s --all --kerberoast\n"
            "  %s --target \"DC2016$\" 0\n"
            "  %s --target \"CN=DC2016,OU=Domain Controllers,DC=pentest,DC=local\" 1 --detailed --kerberoast\n",
            argv[0], argv[0], argv[0], argv[0]);
        return 1;
    }

    const char* targetIdentifier = NULL;
    BOOL isTargetDN = FALSE;
    const char* searchOu = "";
    const char* dcAddress = "";
    BOOL useLdaps = FALSE;
    BOOL detailed = TRUE;
    BOOL kerberoastAnalysis = FALSE;
    BOOL listAll = FALSE;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--all") == 0) {
            listAll = TRUE;
        }
        else if (strcmp(argv[i], "--target") == 0 && i + 2 < argc) {
            targetIdentifier = argv[++i];
            isTargetDN = (atoi(argv[++i]) != 0);
        }
        else if (strcmp(argv[i], "--search-ou") == 0 && i + 1 < argc) {
            searchOu = argv[++i];
        }
        else if (strcmp(argv[i], "--dc") == 0 && i + 1 < argc) {
            dcAddress = argv[++i];
        }
        else if (strcmp(argv[i], "--ldaps") == 0) {
            useLdaps = TRUE;
        }
        else if (strcmp(argv[i], "--detailed") == 0) {
            detailed = TRUE;
        }
        else if (strcmp(argv[i], "--simple") == 0) {
            detailed = FALSE;
        }
        else if (strcmp(argv[i], "--kerberoast") == 0) {
            kerberoastAnalysis = TRUE;
        }
        else {
            fprintf(stderr, "[-] Unknown option: %s\n", argv[i]);
            return 1;
        }
    }

    GetSPNs(targetIdentifier, isTargetDN, searchOu, dcAddress, useLdaps, detailed, kerberoastAnalysis, listAll);
    return 0;
}