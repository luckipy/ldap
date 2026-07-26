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


#define UF_TRUSTED_FOR_DELEGATION           0x00080000
#define UF_NOT_DELEGATED                    0x00100000
#define UF_TRUSTED_TO_AUTH_FOR_DELEGATION   0x01000000


typedef struct {
    BOOL hasUnconstrainedDelegation;
    BOOL hasConstrainedDelegation;
    BOOL hasProtocolTransition;
    BOOL notDelegated;
    char** spns;
    int spnCount;
} DelegationInfo;


DelegationInfo* ParseDelegation(LDAP* ld, LDAPMessage* entry) {
    if (!ld || !entry) return NULL;

    DelegationInfo* info = (DelegationInfo*)calloc(1, sizeof(DelegationInfo));
    if (!info) return NULL;

    char** uacValues = ldap_get_valuesA(ld, entry, (char*)"userAccountControl");
    if (uacValues && uacValues[0]) {
        DWORD uac = (DWORD)strtol(uacValues[0], NULL, 10);
        info->hasUnconstrainedDelegation = (uac & UF_TRUSTED_FOR_DELEGATION) != 0;
        info->hasProtocolTransition = (uac & UF_TRUSTED_TO_AUTH_FOR_DELEGATION) != 0;
        info->notDelegated = (uac & UF_NOT_DELEGATED) != 0;
        ldap_value_freeA(uacValues);
    }

    char** spnValues = ldap_get_valuesA(ld, entry, (char*)"msDS-AllowedToDelegateTo");
    if (spnValues) {
        info->spnCount = 0;
        while (spnValues[info->spnCount] != NULL) {
            info->spnCount++;
        }

        if (info->spnCount > 0) {
            info->hasConstrainedDelegation = TRUE;
            info->spns = (char**)calloc(info->spnCount + 1, sizeof(char*));
            for (int i = 0; i < info->spnCount; i++) {
                info->spns[i] = _strdup(spnValues[i]);
            }
            info->spns[info->spnCount] = NULL;
        }
        ldap_value_freeA(spnValues);
    }

    return info;
}


void FreeDelegationInfo(DelegationInfo* info) {
    if (!info) return;

    if (info->spns) {
        for (int i = 0; i < info->spnCount; i++) {
            if (info->spns[i]) free(info->spns[i]);
        }
        free(info->spns);
    }
    free(info);
}

void PrintDelegationInfo(DelegationInfo* info, const char* objectDN) {
    if (!info) return;

    printf("\n[+] Delegation Configuration\n");
    printf("========================================\n");
    printf("  Object DN: %s\n", objectDN ? objectDN : "[Unknown]");
    printf("========================================\n");

    printf("\n[*] UAC Delegation Flags:\n");
    if (info->hasUnconstrainedDelegation) {
        printf("     TRUSTED_FOR_DELEGATION (Unconstrained Delegation Enabled)\n");
        printf("       - Account is trusted for Kerberos delegation\n");
        printf("       - Can impersonate any user to any service\n");
        printf("       -   HIGH RISK: Attackers can compromise this account\n");
    }
    if (info->hasProtocolTransition) {
        printf("    TRUSTED_TO_AUTH_FOR_DELEGATION (Protocol Transition Enabled)\n");
        printf("       - Account is trusted for constrained delegation with protocol transition\n");
        printf("       - Can impersonate users without their consent\n");
        printf("       -   HIGH RISK: Attackers can impersonate any user\n");
    }
    if (info->hasConstrainedDelegation) {
        printf("     CONSTRAINED DELEGATION (SPNs configured)\n");
        printf("       - Account can delegate to specific services only\n");
        printf("       -   MEDIUM RISK: Still a delegation risk\n");
    }
    if (info->notDelegated) {
        printf("     NOT_DELEGATED (Account cannot be delegated)\n");
        printf("       - Account is protected from delegation\n");
        printf("       - SECURE: Account cannot be used for delegation attacks\n");
    }
    if (!info->hasUnconstrainedDelegation &&
        !info->hasProtocolTransition &&
        !info->hasConstrainedDelegation &&
        !info->notDelegated) {
        printf("    ℹ️  No delegation flags set (Regular account)\n");
    }

    // Constrained Delegation SPNs
    if (info->hasConstrainedDelegation && info->spnCount > 0) {
        printf("\n[*] Constrained Delegation SPNs (%d):\n", info->spnCount);
        printf("    Services this account can delegate to:\n");
        for (int i = 0; i < info->spnCount; i++) {
            printf("      %d. %s\n", i + 1, info->spns[i]);
        }
    }

    // Security Assessment
    printf("\n[+] Security Assessment:\n");
    printf("========================================\n");

    int riskScore = 0;

    if (info->hasUnconstrainedDelegation) {
        printf("   CRITICAL: Unconstrained Delegation detected!\n");
        printf("     - This is a serious security risk\n");
        printf("     - Attackers can compromise the entire domain\n");
        printf("     - Recommendation: Disable unconstrained delegation\n");
        riskScore += 10;
    }

    if (info->hasProtocolTransition) {
        printf("   HIGH: Protocol Transition enabled!\n");
        printf("     - Attackers can impersonate any user\n");
        printf("     - Recommendation: Disable protocol transition\n");
        riskScore += 8;
    }

    if (info->hasConstrainedDelegation) {
        printf("   MEDIUM: Constrained Delegation is configured\n");
        printf("     - Review the SPNs above for legitimacy\n");
        printf("     - Ensure only necessary services are delegated\n");
        riskScore += 5;
    }

    if (info->notDelegated) {
        printf("   LOW: Account is protected from delegation\n");
        printf("     - Account cannot be used for delegation attacks\n");
        riskScore = 0;
    }

    if (!info->hasUnconstrainedDelegation &&
        !info->hasProtocolTransition &&
        !info->hasConstrainedDelegation &&
        !info->notDelegated) {
        printf("    LOW: No delegation configured\n");
        riskScore = 0;
    }

    printf("\n  Risk Score: %d/10\n", riskScore > 10 ? 10 : riskScore);
    if (riskScore >= 8) {
        printf("    IMMEDIATE ACTION REQUIRED!\n");
    }
    else if (riskScore >= 5) {
        printf("    Review and consider mitigation\n");
    }
    else {
        printf("    No immediate action required\n");
    }
    printf("========================================\n");
}

void GetDelegation(const char* targetIdentifier,
    BOOL isTargetDN,
    const char* searchOu,
    const char* dcAddress,
    BOOL useLdaps)
{
    if (!targetIdentifier || strlen(targetIdentifier) == 0) {
        fprintf(stderr, "[-] Target identifier is required\n");
        return;
    }

    char* dcHostname = NULL;
    LDAP* ld = InitializeLDAPConnection(dcAddress, useLdaps, &dcHostname);
    if (!ld) {
        fprintf(stderr, "[-] Failed to initialize LDAP connection\n");
        return;
    }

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
        printf("[+] Target DN: %s\n", targetDN);
    }

    // Query delegation attributes
    LDAPMessage* searchResult = NULL;
    char* attrs[] = {
        (char*)"msDS-AllowedToDelegateTo",
        (char*)"userAccountControl",
        (char*)"sAMAccountName",
        NULL
    };

    ULONG result = ldap_search_sA(
        ld,
        targetDN,
        LDAP_SCOPE_BASE,
        (char*)"(objectClass=*)",
        attrs,
        0,
        &searchResult
    );

    if (result != LDAP_SUCCESS) {
        fprintf(stderr, "[-] Failed to query delegation\n");
        PrintLdapError("Query delegation", result);
        free(targetDN);
        if (defaultNC) free(defaultNC);
        if (dcHostname) free(dcHostname);
        CleanupLDAP(ld);
        return;
    }

    LDAPMessage* entry = ldap_first_entry(ld, searchResult);
    if (entry) {
        char** samValues = ldap_get_valuesA(ld, entry, (char*)"sAMAccountName");
        if (samValues && samValues[0]) {
            printf("[+] Account: %s\n", samValues[0]);
            ldap_value_freeA(samValues);
        }

        DelegationInfo* info = ParseDelegation(ld, entry);
        if (info) {
            PrintDelegationInfo(info, targetDN);
            FreeDelegationInfo(info);
        }
        else {
            printf("[-] Failed to parse delegation information\n");
        }
    }
    else {
        fprintf(stderr, "[-] No results returned\n");
    }

    ldap_msgfree(searchResult);
    free(targetDN);
    if (defaultNC) free(defaultNC);
    if (dcHostname) free(dcHostname);
    CleanupLDAP(ld);
}

int main(int argc, char* argv[]) {
    if (argc < 3) {
        fprintf(stderr,
            "Usage: %s <target_identifier> <is_target_dn> [search_ou] [dc_address] [use_ldaps]\n"
            "\n"
            "Arguments:\n"
            "  target_identifier  - sAMAccountName or DN of the object\n"
            "  is_target_dn       - 1 if target_identifier is DN, 0 if it's sAMAccountName\n"
            "  search_ou          - (optional) OU to search in (default: defaultNC)\n"
            "  dc_address         - (optional) DC address (default: auto-discover)\n"
            "  use_ldaps          - (optional) 1 for LDAPS, 0 for LDAP (default: 0)\n"
            "\n"
            "Delegation Types:\n"
            "  - Unconstrained: Account can impersonate any user to any service (CRITICAL RISK)\n"
            "  - Constrained: Account can impersonate to specific services only (MEDIUM RISK)\n"
            "  - Protocol Transition: Can impersonate without user consent (HIGH RISK)\n"
            "  - Not Delegated: Account is protected (SECURE)\n"
            "\n"
            "Examples:\n"
            "  %s \"Domain Admins\" 0\n"
            "  %s \"DC2016$\" 0\n"
            "  %s \"CN=Domain Admins,CN=Users,DC=pentest,DC=local\" 1\n"
            "  %s \"Administrator\" 0 \"\" \"\" 0\n",
            argv[0], argv[0], argv[0], argv[0], argv[0], argv[0]);
        return 1;
    }

    const char* targetIdentifier = argv[1];
    BOOL isTargetDN = (atoi(argv[2]) != 0);
    const char* searchOu = (argc > 3) ? argv[3] : "";
    const char* dcAddress = (argc > 4) ? argv[4] : "";
    BOOL useLdaps = (argc > 5) ? (atoi(argv[5]) != 0) : FALSE;

    GetDelegation(targetIdentifier, isTargetDN, searchOu, dcAddress, useLdaps);
    return 0;
}