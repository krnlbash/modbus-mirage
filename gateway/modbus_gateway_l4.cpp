// modbus_gateway_l4.cpp - Level 4: authenticated gateway (pre-shared key)
//
// Level 2 trusts a source IP, which is spoofable. Level 4 replaces that with a
// cryptographic challenge-response: on connect the gateway sends a random
// nonce, and the client must return HMAC-SHA256(shared_key, nonce) before any
// Modbus is proxied. An attacker without the key cannot authenticate no matter
// what source IP they present. Once authenticated, writes are still confined to
// the allowed address ranges (defence in depth).
//
// This is a demonstration of authentication beyond IP, not a production
// protocol (no TLS/replay protection beyond the per-connection nonce, PSK in a
// config). ECS telemetry matches the other gateways, with extra auth events.

#include "modbus_wire.h"
#include "policy.h"
#include "../crypto/sha256.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <cerrno>
#include <ctime>
#include <string>
#include <vector>
#include <csignal>
#include <atomic>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>

namespace {
using namespace mbwire;

std::atomic<bool> g_running{true};
void handle_stop(int) { g_running = false; }
void install_stop(int s){ struct sigaction sa{}; sa.sa_handler=handle_stop; sigemptyset(&sa.sa_mask); sa.sa_flags=0; sigaction(s,&sa,nullptr); }

std::string g_secret = "mirage-shared-key";

std::string now_iso(){ char b[32]; time_t t=time(nullptr); struct tm tmv; localtime_r(&t,&tmv); strftime(b,sizeof(b),"%Y-%m-%dT%H:%M:%S",&tmv); return b; }
std::string jesc(const std::string &s){ std::string o; for(char c:s){ if(c=='"'||c=='\\'){o+='\\';o+=c;} else o+=c; } return o; }

void jlog_decision(const std::string &ip, unsigned fc, int addr, int qty, const char *decision, const char *reason){
    const char *act=(fc>=1&&fc<=4)?"modbus-read":(fc==5||fc==6||fc==15||fc==16)?"modbus-write":"modbus-other";
    const char *outcome=(std::string(decision)=="ALLOW")?"success":"failure";
    printf("{\"@timestamp\":\"%s\",\"event\":{\"module\":\"modbus_mirage\",\"dataset\":\"modbus_mirage.gateway\","
           "\"kind\":\"event\",\"category\":[\"network\"],\"type\":[\"access\"],\"action\":\"%s\",\"outcome\":\"%s\"},"
           "\"source\":{\"ip\":\"%s\"},\"modbus\":{\"function_code\":%u,\"address\":%d,\"quantity\":%d,"
           "\"decision\":\"%s\",\"reason\":\"%s\"}}\n",
           now_iso().c_str(),act,outcome,jesc(ip).c_str(),fc,addr,qty,decision,reason); fflush(stdout);
}
void jlog_auth(const std::string &ip, bool ok){
    printf("{\"@timestamp\":\"%s\",\"event\":{\"module\":\"modbus_mirage\",\"dataset\":\"modbus_mirage.gateway\","
           "\"kind\":\"%s\",\"category\":[\"authentication\"],\"action\":\"gateway-auth\",\"outcome\":\"%s\"},"
           "\"source\":{\"ip\":\"%s\"},\"message\":\"L4 PSK handshake %s\"}\n",
           now_iso().c_str(), ok?"event":"alert", ok?"success":"failure", jesc(ip).c_str(), ok?"ok":"rejected");
    fflush(stdout);
}

int connect_backend(const char *host,int port){ int s=socket(AF_INET,SOCK_STREAM,0); if(s<0)return -1; struct sockaddr_in a{}; a.sin_family=AF_INET; a.sin_port=htons(port); inet_pton(AF_INET,host,&a.sin_addr); if(connect(s,(struct sockaddr*)&a,sizeof(a))<0){close(s);return -1;} return s; }

bool send_str(int s,const std::string &x){ return send_full(s,(const uint8_t*)x.data(),x.size()); }
bool read_line(int s,std::string &out){ out.clear(); char c; while(out.size()<256){ ssize_t r=recv(s,&c,1,0); if(r<=0) return false; if(c=='\n') return true; out+=c; } return true; }

// Level 4 decision: authentication already proved trust, so writes are allowed
// within the permitted address ranges (no source-IP gate).
policy::Decision evaluate_authed(uint8_t func, uint16_t addr, uint16_t qty){
    if (policy::READ_FUNCTION_CODES.count(func)) return policy::Decision::ALLOW;
    if (!policy::WRITE_FUNCTION_CODES.count(func)) return policy::Decision::DENY_UNKNOWN_FUNCTION;
    bool in_range = (func==5||func==15) ? policy::in_any_range(addr,qty,policy::ALLOWED_WRITE_COIL_RANGES)
                                        : policy::in_any_range(addr,qty,policy::ALLOWED_WRITE_REG_RANGES);
    return in_range ? policy::Decision::ALLOW : policy::Decision::DENY_ADDRESS;
}

bool authenticate(int cs, const std::string &ip){
    struct timeval tv{5,0}; setsockopt(cs,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));
    // nonce: 8 random bytes as hex
    uint8_t nb[8]; for(int i=0;i<8;i++) nb[i]=(uint8_t)(rand()&0xff);
    std::string nonce = crypto::hex(nb,8);
    if (!send_str(cs, "NONCE "+nonce+"\n")) return false;
    std::string line;
    if (!read_line(cs, line)) return false;
    std::string expect = crypto::hex(crypto::hmac_sha256((const uint8_t*)g_secret.data(), g_secret.size(),
                                                         (const uint8_t*)nonce.data(), nonce.size()).data(), 32);
    bool ok = (line.rfind("AUTH ",0)==0) && (line.substr(5)==expect);
    jlog_auth(ip, ok);
    send_str(cs, ok ? "OK\n" : "DENIED\n");
    if (ok) { struct timeval z{0,0}; setsockopt(cs,SOL_SOCKET,SO_RCVTIMEO,&z,sizeof(z)); }
    return ok;
}

void handle_client(int cs, const std::string &ip, const char *bhost, int bport){
    if (!authenticate(cs, ip)) { close(cs); return; }
    int bs = connect_backend(bhost,bport);
    if (bs<0){ close(cs); return; }
    std::vector<uint8_t> req;
    while (read_modbus_frame(cs, req)){
        uint8_t func; uint16_t addr,qty;
        if (!parse_request(req,func,addr,qty)){ if(req.size()>=8){ auto r=build_exception(req,EXC_ILLEGAL_DATA_VALUE); send_full(cs,r.data(),r.size()); } continue; }
        policy::Decision d = evaluate_authed(func,addr,qty);
        if (d==policy::Decision::ALLOW){
            jlog_decision(ip,func,addr,qty,"ALLOW","policy-ok");
            if(!send_full(bs,req.data(),req.size())) break;
            std::vector<uint8_t> resp; if(!read_modbus_frame(bs,resp)) break;
            send_full(cs,resp.data(),resp.size());
        } else if (d==policy::Decision::DENY_ADDRESS){
            jlog_decision(ip,func,addr,qty,"DENY","out-of-range");
            auto r=build_exception(req,EXC_ILLEGAL_DATA_ADDRESS); send_full(cs,r.data(),r.size());
        } else {
            jlog_decision(ip,func,addr,qty,"DENY","unknown-function");
            auto r=build_exception(req,EXC_ILLEGAL_FUNCTION); send_full(cs,r.data(),r.size());
        }
    }
    close(bs); close(cs);
}

} // namespace

int main(int argc, char **argv){
    const char *laddr="127.0.0.1"; int lport=15023; const char *bhost="127.0.0.1"; int bport=15020;
    if(argc>=2) laddr=argv[1];
    if(argc>=3) lport=atoi(argv[2]);
    if(argc>=4) bhost=argv[3];
    if(argc>=5) bport=atoi(argv[4]);
    if(const char *k=getenv("MIRAGE_L4_KEY")) g_secret=k;
    srand((unsigned)time(nullptr) ^ (unsigned)getpid());
    install_stop(SIGINT); install_stop(SIGTERM);

    int srv=socket(AF_INET,SOCK_STREAM,0); int opt=1; setsockopt(srv,SOL_SOCKET,SO_REUSEADDR,&opt,sizeof(opt));
    struct sockaddr_in a{}; a.sin_family=AF_INET; a.sin_port=htons(lport); inet_pton(AF_INET,laddr,&a.sin_addr);
    if(bind(srv,(struct sockaddr*)&a,sizeof(a))<0){ fprintf(stderr,"bind failed: %s\n",strerror(errno)); return 1; }
    listen(srv,1);
    printf("{\"@timestamp\":\"%s\",\"event\":{\"module\":\"modbus_mirage\",\"dataset\":\"modbus_mirage.gateway\","
           "\"kind\":\"event\",\"action\":\"gateway-info\"},\"message\":\"modbus_gateway_l4 (PSK auth) on %s:%d\"}\n",
           now_iso().c_str(),laddr,lport); fflush(stdout);
    while(g_running){
        struct sockaddr_in ca{}; socklen_t cl=sizeof(ca);
        int cs=accept(srv,(struct sockaddr*)&ca,&cl);
        if(cs<0){ if(!g_running) break; continue; }
        char ip[INET_ADDRSTRLEN]; inet_ntop(AF_INET,&ca.sin_addr,ip,sizeof(ip));
        handle_client(cs,std::string(ip),bhost,bport);
    }
    close(srv);
    return 0;
}
