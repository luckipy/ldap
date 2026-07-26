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

// User Account Control (UAC) flags
// Reference: https://docs.microsoft.com/en-us/troubleshoot/windows-server/identity/useraccountcontrol-manipulate-account-properties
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

// Account type flags (should never be cleared)
#define UF_ACCOUNT_TYPE_MASK (UF_NORMAL_ACCOUNT | UF_WORKSTATION_TRUST_ACCOUNT | UF_SERVER_TRUST_ACCOUNT | UF_INTERDOMAIN_TRUST_ACCOUNT)

typedef struct {
    const char* name;
    DWORD value;
    const char* description;
    const char* security_implication;
} UAC_FLAG_MAP;

static const UAC_FLAG_MAP uacFlags[] = {
    {"SCRIPT", UF_SCRIPT, "Logon script executed", "User has a logon script"},
    {"ACCOUNTDISABLE", UF_ACCOUNTDISABLE, "Account disabled", "Account cannot be used"},
    {"HOMEDIR_REQUIRED", UF_HOMEDIR_REQUIRED, "Home directory required", "Home directory is required"},
    {"LOCKOUT", UF_LOCKOUT, "Account locked out", "Account is locked due to bad password attempts"},
    {"PASSWD_NOTREQD", UF_PASSWD_NOTREQD, "No password required", "Account has no password set"},
    {"PASSWD_CANT_CHANGE", UF_PASSWD_CANT_CHANGE, "User cannot change password", "Password change is disabled"},
    {"ENCRYPTED_TEXT_PWD_ALLOWED", UF_ENCRYPTED_TEXT_PWD_ALLOWED, "Reversible encryption enabled", "Password stored using reversible encryption"},
    {"TEMP_DUPLICATE_ACCOUNT", UF_TEMP_DUPLICATE_ACCOUNT, "Local user account", "Local account (not domain)"},
    {"NORMAL_ACCOUNT", UF_NORMAL_ACCOUNT, "Normal user account", "Standard user account"},
    {"INTERDOMAIN_TRUST_ACCOUNT", UF_INTERDOMAIN_TRUST_ACCOUNT, "Interdomain trust account", "Trust account for interdomain"},
    {"WORKSTATION_TRUST_ACCOUNT", UF_WORKSTATION_TRUST_ACCOUNT, "Computer account", "Computer account"},
    {"SERVER_TRUST_ACCOUNT", UF_SERVER_TRUST_ACCOUNT, "Domain controller account", "Domain controller account"},
    {"DONT_EXPIRE_PASSWD", UF_DONT_EXPIRE_PASSWD, "Password never expires", "Password does not expire"},
    {"MNS_LOGON_ACCOUNT", UF_MNS_LOGON_ACCOUNT, "MNS logon account", "MNS logon account"},
    {"SMARTCARD_REQUIRED", UF_SMARTCARD_REQUIRED, "Smart card required", "Smart card is required for logon"},
    {"TRUSTED_FOR_DELEGATION", UF_TRUSTED_FOR_DELEGATION, "Trusted for delegation", "Account is trusted for Kerberos delegation"},
    {"NOT_DELEGATED", UF_NOT_DELEGATED, "Cannot be delegated", "Account cannot be delegated"},
    {"USE_DES_KEY_ONLY", UF_USE_DES_KEY_ONLY, "DES encryption only", "Restricted to DES encryption types"},
    {"DONT_REQ_PREAUTH", UF_DONT_REQ_PREAUTH, "Pre-authentication not required", "Vulnerable to AS-REP roasting!"},
    {"PASSWORD_EXPIRED", UF_PASSWORD_EXPIRED, "Password expired", "Password has expired"},
    {"TRUSTED_TO_AUTH_FOR_DELEGATION", UF_TRUSTED_TO_AUTH_FOR_DELEGATION, "Trusted for constrained delegation", "Enabled for constrained delegation"},
    {"NO_AUTH_DATA_REQUIRED", UF_NO_AUTH_DATA_REQUIRED, "No Kerberos PAC required", "Does not require Kerberos PAC"},
    {"PARTIAL_SECRETS_ACCOUNT", UF_PARTIAL_SECRETS_ACCOUNT, "RODC partial secrets", "RODC partial secrets account"},
    {NULL, 0, NULL, NULL}
};

void PrintUACFlags(DWORD uacValue, BOOL showAllFlags) {
    printf("\n[+] UserAccountControl Information:\n");
    printf("========================================\n");
    printf("UAC Value: 0x%08X (%lu)\n", uacValue, uacValue);
    printf("========================================\n");

    printf("\n[+] Account Type:\n");
    if (uacValue & UF_NORMAL_ACCOUNT) {
        printf("    Normal User Account\n");
    }
    else if (uacValue & UF_WORKSTATION_TRUST_ACCOUNT) {
        printf("    Computer Account\n");
    }
    else if (uacValue & UF_SERVER_TRUST_ACCOUNT) {
        printf("    Domain Controller Account\n");
    }
    else if (uacValue & UF_INTERDOMAIN_TRUST_ACCOUNT) {
        printf("    Interdomain Trust Account\n");
    }
    else {
        printf("    Unknown Account Type\n");
    }

    printf("\n[+] Active Flags:\n");
    BOOL foundAny = FALSE;
    BOOL hasSecurityImplication = FALSE;

    for (int i = 0; uacFlags[i].name != NULL; i++) {
        if (uacValue & uacFlags[i].value) {
            printf("    %-35s 0x%08X\n", uacFlags[i].name, uacFlags[i].value);
            printf("        %s\n", uacFlags[i].description);

            if (uacFlags[i].security_implication &&
                strstr(uacFlags[i].security_implication, "Vulnerable") != NULL) {
                printf("          SECURITY RISK: %s\n", uacFlags[i].security_implication);
                hasSecurityImplication = TRUE;
            }
            else if (uacFlags[i].security_implication) {
                printf("          %s\n", uacFlags[i].security_implication);
            }
            foundAny = TRUE;
        }
    }

    if (!foundAny) {
        printf("    (No flags set)\n");
    }

    if (showAllFlags) {
        printf("\n[+] Inactive Flags:\n");
        BOOL hasInactive = FALSE;
        for (int i = 0; uacFlags[i].name != NULL; i++) {
            if (!(uacValue & uacFlags[i].value)) {
                printf("    %-35s\n", uacFlags[i].name);
                hasInactive = TRUE;
            }
        }
        if (!hasInactive) {
            printf("    (All flags are active)\n");
        }
    }

    if (hasSecurityImplication) {
        printf("\n[+] Security Recommendations:\n");
        printf("========================================\n");

        if (uacValue & UF_DONT_REQ_PREAUTH) {
            printf("      Account is vulnerable to AS-REP Roasting attacks!\n");
            printf("        - Disable DONT_REQ_PREAUTH flag\n");
            printf("        - Use Kerberos pre-authentication\n");
        }

        if (uacValue & UF_TRUSTED_FOR_DELEGATION) {
            printf("      Account is trusted for delegation!\n");
            printf("        - Review delegation permissions\n");
            printf("        - Consider using constrained delegation\n");
        }

        if (uacValue & UF_TRUSTED_TO_AUTH_FOR_DELEGATION) {
            printf("      Account is trusted for constrained delegation!\n");
            printf("        - Review constrained delegation configurations\n");
            printf("        - Ensure only necessary services are delegated\n");
        }

        if (uacValue & UF_ENCRYPTED_TEXT_PWD_ALLOWED) {
            printf("      Reversible encryption is enabled!\n");
            printf("        - Password is stored in reversible format\n");
            printf("        - Disable reversible encryption\n");
        }

        if (uacValue & UF_PASSWD_NOTREQD) {
            printf("      Account has no password!\n");
            printf("        - Set a strong password\n");
            printf("        - Require password for this account\n");
        }

        if (uacValue & UF_ACCOUNTDISABLE) {
            printf("      Account is disabled\n");
            printf("        - Enable only when needed\n");
        }

        printf("========================================\n");
    }

    printf("\n");
}

void PrintUACAsCSV(DWORD uacValue) {
    printf("\nUAC Value,%lu,0x%08X\n", uacValue, uacValue);
    printf("Flag Name,Value,Status\n");

    for (int i = 0; uacFlags[i].name != NULL; i++) {
        printf("%s,0x%08X,%s\n",
            uacFlags[i].name,
            uacFlags[i].value,
            (uacValue & uacFlags[i].value) ? "Enabled" : "Disabled");
    }
}

void GetUAC(const char* targetIdentifier,
    BOOL isTargetDN,
    const char* searchOu,
    const char* dcAddress,
    BOOL useLdaps,
    BOOL showAllFlags,
    BOOL csvOutput)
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
        printf("[+] Object DN: %s\n", targetDN);
    }

    // Query UAC attribute
    LDAPMessage* searchResult = NULL;
    char* attrs[] = { (char*)"userAccountControl", NULL };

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
        fprintf(stderr, "[-] Failed to query UAC\n");
        PrintLdapError("Query UAC", result);
        free(targetDN);
        if (defaultNC) free(defaultNC);
        if (dcHostname) free(dcHostname);
        CleanupLDAP(ld);
        return;
    }

    LDAPMessage* entry = ldap_first_entry(ld, searchResult);
    if (entry) {
        char** values = ldap_get_valuesA(ld, entry, (char*)"userAccountControl");
        if (values && values[0]) {
            DWORD uacValue = (DWORD)strtol(values[0], NULL, 10);

            if (csvOutput) {
                PrintUACAsCSV(uacValue);
            }
            else {
                PrintUACFlags(uacValue, showAllFlags);
            }

            ldap_value_freeA(values);
        }
        else {
            printf("[*] No userAccountControl attribute found (object may not be a user)\n");
        }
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
            "Usage: %s <target_identifier> <is_target_dn> [search_ou] [dc_address] [use_ldaps] [show_all_flags] [csv_output]\n"
            "\n"
            "Arguments:\n"
            "  target_identifier  - sAMAccountName or DN of the object\n"
            "  is_target_dn       - 1 if target_identifier is DN, 0 if it's sAMAccountName\n"
            "  search_ou          - (optional) OU to search in (default: defaultNC)\n"
            "  dc_address         - (optional) DC address (default: auto-discover)\n"
            "  use_ldaps          - (optional) 1 for LDAPS, 0 for LDAP (default: 0)\n"
            "  show_all_flags     - (optional) 1 to show all flags (active + inactive), 0 for active only (default: 0)\n"
            "  csv_output         - (optional) 1 for CSV output, 0 for formatted output (default: 0)\n"
            "\n"
            "Examples:\n"
            "  %s \"Administrator\" 0\n"
            "  %s \"Administrator\" 0 \"\" \"\" 0 1\n"
            "  %s \"test\" 0 \"OU=Users,DC=pentest,DC=local\" \"\" 0\n"
            "  %s \"CN=Administrator,CN=Users,DC=pentest,DC=local\" 1\n"
            "  %s \"Domain Admins\" 0 \"\" \"\" 0 1 1  (CSV output)\n",
            argv[0], argv[0], argv[0], argv[0], argv[0], argv[0]);
        return 1;
    }

    const char* targetIdentifier = argv[1];
    BOOL isTargetDN = (atoi(argv[2]) != 0);
    const char* searchOu = (argc > 3) ? argv[3] : "";
    const char* dcAddress = (argc > 4) ? argv[4] : "";
    BOOL useLdaps = (argc > 5) ? (atoi(argv[5]) != 0) : FALSE;
    BOOL showAllFlags = (argc > 6) ? (atoi(argv[6]) != 0) : FALSE;
    BOOL csvOutput = (argc > 7) ? (atoi(argv[7]) != 0) : FALSE;

    GetUAC(targetIdentifier, isTargetDN, searchOu, dcAddress, useLdaps, showAllFlags, csvOutput);
    return 0;
}