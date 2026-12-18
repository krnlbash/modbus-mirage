// opcua_toolkit.c
//
// Minimal OPC-UA client that demonstrates the authentication contrast with
// Modbus against opcua_track_sim:
//
//   anon   try to connect with no credentials   -> expected to be REJECTED
//   auth   connect as operator/trackpass         -> succeeds, reads the nodes
//
// Against the Modbus simulator, the equivalent of "anon" always works - that
// is the whole exposure this project is about. Here it does not.
//
// Teaching/testbed client only.

#include <open62541/client.h>
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

static const char *URL = "opc.tcp://127.0.0.1:4840";

static void read_int(UA_Client *client, const char *id) {
    UA_Variant val;
    UA_Variant_init(&val);
    UA_StatusCode rc = UA_Client_readValueAttribute(client, UA_NODEID_STRING(1, (char *)id), &val);
    if (rc == UA_STATUSCODE_GOOD && UA_Variant_hasScalarType(&val, &UA_TYPES[UA_TYPES_INT32]))
        printf("    %-16s = %d\n", id, *(UA_Int32 *)val.data);
    else
        printf("    %-16s -> read failed (0x%08x)\n", id, (unsigned)rc);
    UA_Variant_clear(&val);
}

static void usage(const char *prog) {
    fprintf(stderr,
        "Usage: %s <mode>\n"
        "  anon   Try to connect with no credentials (expected to be rejected)\n"
        "  auth   Connect as operator/trackpass and read the track nodes\n",
        prog);
}

int main(int argc, char **argv) {
    if (argc < 2) { usage(argv[0]); return 1; }
    const char *mode = argv[1];

    UA_Client *client = UA_Client_new();
    UA_ClientConfig_setDefault(UA_Client_getConfig(client));

    int ret = 0;
    if (strcmp(mode, "anon") == 0) {
        printf("[*] Connecting anonymously to %s ...\n", URL);
        UA_StatusCode rc = UA_Client_connect(client, URL);
        if (rc != UA_STATUSCODE_GOOD) {
            printf("[+] Anonymous connect REJECTED (0x%08x) - OPC-UA required a credential.\n", (unsigned)rc);
        } else {
            printf("[!] Anonymous connect SUCCEEDED - the server is not enforcing authentication.\n");
            UA_Client_disconnect(client);
        }
    } else if (strcmp(mode, "auth") == 0) {
        printf("[*] Connecting to %s as 'operator' ...\n", URL);
        UA_StatusCode rc = UA_Client_connectUsername(client, URL, "operator", "trackpass");
        if (rc != UA_STATUSCODE_GOOD) {
            printf("[-] Authenticated connect failed (0x%08x).\n", (unsigned)rc);
            ret = 1;
        } else {
            printf("[+] Authenticated. Reading track nodes:\n");
            read_int(client, "track1.bearing");
            read_int(client, "track1.active");
            read_int(client, "track1.iff");
            UA_Client_disconnect(client);
        }
    } else {
        usage(argv[0]);
        ret = 1;
    }

    UA_Client_delete(client);
    return ret;
}
