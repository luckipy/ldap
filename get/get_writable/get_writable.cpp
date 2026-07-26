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

typedef struct {
    char* distinguishedName;
    char** writableAttributes;
    int writableAttrCount;
    char** creatableChildClasses;
    int creatableChildCount;
    BOOL hasWritePerms;
    BOOL hasCreateChild;
} WritableObject;

void PrintWritableObject(WritableObject* obj, BOOL detailed, int index) {
    if (!obj || !obj->distinguishedName) return;

    if (detailed) {
        printf("\n[Object #%d]\n", index);
        printf("  distinguishedName: %s\n", obj->distinguishedName);

        if (obj->hasWritePerms && obj->writableAttrCount > 0) {
            printf("  Writable Attributes (%d):\n", obj->writableAttrCount);
            for (int i = 0; i < obj->writableAttrCount; i++) {
                printf("    - %s (WRITE)\n", obj->writableAttributes[i]);
            }
        }

        if (obj->hasCreateChild && obj->creatableChildCount > 0) {
            printf("  Creatable Child Classes (%d):\n", obj->creatableChildCount);
            for (int i = 0; i < obj->creatableChildCount; i++) {
                printf("    - %s (CREATE_CHILD)\n", obj->creatableChildClasses[i]);
            }
        }

        printf("\n");
    }
    else {
        printf("\n[Object #%d]\n", index);
        printf("  distinguishedName: %s\n", obj->distinguishedName);

        if (obj->hasWritePerms && obj->hasCreateChild) {
            printf("  permission: WRITE, CREATE_CHILD\n");
        }
        else if (obj->hasWritePerms) {
            printf("  permission: WRITE\n");
        }
        else if (obj->hasCreateChild) {
            printf("  permission: CREATE_CHILD\n");
        }

        if (obj->hasWritePerms) {
            printf("  writable_attributes: %d\n", obj->writableAttrCount);
        }
        if (obj->hasCreateChild) {
            printf("  creatable_child_classes: %d\n", obj->creatableChildCount);
        }

        printf("\n");
    }
}

void FreeWritableObject(WritableObject* obj) {
    if (!obj) return;

    if (obj->distinguishedName) free(obj->distinguishedName);

    if (obj->writableAttributes) {
        for (int i = 0; i < obj->writableAttrCount; i++) {
            if (obj->writableAttributes[i]) free(obj->writableAttributes[i]);
        }
        free(obj->writableAttributes);
    }

    if (obj->creatableChildClasses) {
        for (int i = 0; i < obj->creatableChildCount; i++) {
            if (obj->creatableChildClasses[i]) free(obj->creatableChildClasses[i]);
        }
        free(obj->creatableChildClasses);
    }
}

WritableObject* ParseWritableObject(LDAP* ld, LDAPMessage* entry) {
    if (!ld || !entry) return NULL;

    WritableObject* obj = (WritableObject*)calloc(1, sizeof(WritableObject));
    if (!obj) return NULL;

    char** dnValues = ldap_get_valuesA(ld, entry, (char*)"distinguishedName");
    if (dnValues && dnValues[0]) {
        obj->distinguishedName = _strdup(dnValues[0]);
        ldap_value_freeA(dnValues);
    }

    if (!obj->distinguishedName) {
        free(obj);
        return NULL;
    }

    char** effectiveAttrs = ldap_get_valuesA(ld, entry, (char*)"allowedAttributesEffective");
    if (effectiveAttrs && effectiveAttrs[0]) {
        int count = 0;
        while (effectiveAttrs[count] != NULL) count++;

        obj->writableAttrCount = count;
        obj->writableAttributes = (char**)calloc(count + 1, sizeof(char*));

        for (int i = 0; i < count; i++) {
            obj->writableAttributes[i] = _strdup(effectiveAttrs[i]);
        }
        obj->writableAttributes[count] = NULL;
        obj->hasWritePerms = TRUE;

        ldap_value_freeA(effectiveAttrs);
    }

    char** childClasses = ldap_get_valuesA(ld, entry, (char*)"allowedChildClassesEffective");
    if (childClasses && childClasses[0]) {
        int count = 0;
        while (childClasses[count] != NULL) count++;

        obj->creatableChildCount = count;
        obj->creatableChildClasses = (char**)calloc(count + 1, sizeof(char*));

        for (int i = 0; i < count; i++) {
            obj->creatableChildClasses[i] = _strdup(childClasses[i]);
        }
        obj->creatableChildClasses[count] = NULL;
        obj->hasCreateChild = TRUE;

        ldap_value_freeA(childClasses);
    }

    return obj;
}

void FindWritableObjects(const char* searchOu,
    const char* dcAddress,
    BOOL useLdaps,
    BOOL detailed,
    const char* targetFilter)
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
    printf("[*] Search Base: %s\n", searchBase);

    const char* filter = targetFilter ? targetFilter :
        "(|(objectClass=user)(objectClass=computer)(objectClass=group)(objectClass=organizationalUnit))";
    printf("[*] Filter: %s\n", filter);

    LDAPMessage* searchResult = NULL;
    char* attrs[] = {
        (char*)"distinguishedName",
        (char*)"objectClass",
        (char*)"allowedAttributesEffective",
        (char*)"allowedChildClassesEffective",
        NULL
    };

    ULONG result = ldap_search_sA(
        ld,
        (char*)searchBase,
        LDAP_SCOPE_SUBTREE,
        (char*)filter,
        attrs,
        0,
        &searchResult
    );

    if (result != LDAP_SUCCESS) {
        fprintf(stderr, "[-] Failed to search for objects\n");
        PrintLdapError("Search objects", result);
        free(defaultNC);
        if (dcHostname) free(dcHostname);
        CleanupLDAP(ld);
        return;
    }

    int totalCount = ldap_count_entries(ld, searchResult);
    printf("[*] Total objects found: %d\n", totalCount);

    WritableObject** writableObjects = NULL;
    int writableCount = 0;
    int maxObjects = 1000;

    writableObjects = (WritableObject**)calloc(maxObjects, sizeof(WritableObject*));
    if (!writableObjects) {
        fprintf(stderr, "[-] Failed to allocate memory\n");
        ldap_msgfree(searchResult);
        free(defaultNC);
        if (dcHostname) free(dcHostname);
        CleanupLDAP(ld);
        return;
    }

    LDAPMessage* entry = ldap_first_entry(ld, searchResult);
    while (entry != NULL && writableCount < maxObjects) {
        WritableObject* obj = ParseWritableObject(ld, entry);

        if (obj && (obj->hasWritePerms || obj->hasCreateChild)) {
            writableObjects[writableCount] = obj;
            writableCount++;
        }
        else {
            FreeWritableObject(obj);
            free(obj);
        }

        entry = ldap_next_entry(ld, entry);
    }

    ldap_msgfree(searchResult);

    printf("\n[+] Found %d objects with write permissions\n", writableCount);
    printf("========================================\n");

    if (writableCount > 0) {
        for (int i = 0; i < writableCount; i++) {
            PrintWritableObject(writableObjects[i], detailed, i + 1);
        }
    }
    else {
        printf("  No writable objects found.\n");
        printf("  (This might mean the current user has no write permissions)\n");
    }
    printf("========================================\n");

    for (int i = 0; i < writableCount; i++) {
        FreeWritableObject(writableObjects[i]);
        free(writableObjects[i]);
    }
    free(writableObjects);

    free(defaultNC);
    if (dcHostname) free(dcHostname);
    CleanupLDAP(ld);
}

int main(int argc, char* argv[]) {
    if (argc < 3) {
        fprintf(stderr,
            "Usage: %s <search_ou> <dc_address> <use_ldaps> <detailed> [filter]\n"
            "\n"
            "Arguments:\n"
            "  search_ou    - OU to search in (empty = default NC)\n"
            "  dc_address   - DC address (empty = auto-discover)\n"
            "  use_ldaps    - 1 for LDAPS, 0 for LDAP\n"
            "  detailed     - 1 for detailed output, 0 for summary\n"
            "  filter       - (optional) Custom LDAP filter (default: users, computers, groups, OUs)\n"
            "\n"
            "Default filter: (|(objectClass=user)(objectClass=computer)(objectClass=group)(objectClass=organizationalUnit))\n"
            "\n"
            "Examples:\n"
            "  %s \"\" \"\" 0 0\n"
            "  %s \"\" \"\" 0 1\n"
            "  %s \"OU=Users,DC=pentest,DC=local\" \"\" 0 1\n"
            "  %s \"\" \"\" 0 1 \"(objectClass=user)\"\n"
            "  %s \"\" \"\" 0 1 \"(&(objectClass=user)(adminCount=1))\"\n",
            argv[0], argv[0], argv[0], argv[0], argv[0], argv[0]);
        return 1;
    }

    const char* searchOu = argv[1];
    const char* dcAddress = argv[2];
    BOOL useLdaps = (atoi(argv[3]) != 0);
    BOOL detailed = (atoi(argv[4]) != 0);
    const char* filter = (argc > 5) ? argv[5] : NULL;

    FindWritableObjects(searchOu, dcAddress, useLdaps, detailed, filter);
    return 0;
}