// opcua_track_sim.c
//
// OPC-UA counterpart to the Modbus track simulator, built on open62541.
// It exposes the same kind of track data (bearing / active / IFF) in an
// OPC-UA address space, but - unlike Modbus TCP - it REQUIRES a
// username/password session and rejects anonymous clients.
//
// The point is the contrast: Modbus TCP has no concept of a session, a user,
// or a credential, so any client that can reach the port can read and write.
// OPC-UA was designed later, with authentication and (optionally) encryption
// in the protocol itself. This target shows that difference concretely.
//
// Teaching/testbed target only. Default demo credentials below are not secret.
//
// Build: cmake -S . -B build -DBUILD_OPCUA=ON   (pulls open62541 via FetchContent)

#include <open62541/server.h>
#include <open62541/server_config_default.h>
#include <open62541/plugin/accesscontrol_default.h>
#include <signal.h>
#include <stdlib.h>

static volatile UA_Boolean running = true;
static void stop_handler(int sig) { (void)sig; running = false; }

static void add_int_var(UA_Server *server, const char *id, const char *name, UA_Int32 initial) {
    UA_VariableAttributes attr = UA_VariableAttributes_default;
    UA_Int32 v = initial;
    UA_Variant_setScalar(&attr.value, &v, &UA_TYPES[UA_TYPES_INT32]);
    attr.displayName = UA_LOCALIZEDTEXT("en-US", (char *)name);
    attr.accessLevel = UA_ACCESSLEVELMASK_READ | UA_ACCESSLEVELMASK_WRITE;
    UA_Server_addVariableNode(
        server,
        UA_NODEID_STRING(1, (char *)id),
        UA_NODEID_NUMERIC(0, UA_NS0ID_OBJECTSFOLDER),
        UA_NODEID_NUMERIC(0, UA_NS0ID_ORGANIZES),
        UA_QUALIFIEDNAME(1, (char *)name),
        UA_NODEID_NUMERIC(0, UA_NS0ID_BASEDATAVARIABLETYPE),
        attr, NULL, NULL);
}

int main(void) {
    signal(SIGINT, stop_handler);
    signal(SIGTERM, stop_handler);

    UA_Server *server = UA_Server_new();
    UA_ServerConfig *config = UA_Server_getConfig(server);
    UA_ServerConfig_setDefault(config);

    // Require a username/password login and reject anonymous sessions.
    static UA_UsernamePasswordLogin logins[1];
    logins[0].username = UA_STRING("operator");
    logins[0].password = UA_STRING("trackpass");
    if (config->accessControl.clear)
        config->accessControl.clear(&config->accessControl);
    UA_AccessControl_default(config, false, NULL, 1, logins);

    add_int_var(server, "track1.bearing", "Track1Bearing",    45);
    add_int_var(server, "track1.active",  "Track1Active",      1);
    add_int_var(server, "track1.iff",     "Track1IFFFriend",   1);

    UA_StatusCode rc = UA_Server_run(server, &running);
    UA_Server_delete(server);
    return rc == UA_STATUSCODE_GOOD ? EXIT_SUCCESS : EXIT_FAILURE;
}
