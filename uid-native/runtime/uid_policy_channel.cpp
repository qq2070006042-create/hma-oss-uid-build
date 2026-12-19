#include "uid_policy_channel.hpp"
#include "uid_notification.hpp"
#include "uid_policy_constants.hpp"
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/types.h>
#include <unistd.h>
#include <poll.h>
#include <pthread.h>
#include <fcntl.h>
#include <array>
#include <atomic>
#include <cstring>
#include <cerrno>
#include <cstddef>
#include <new>
#include <mutex>

namespace hma_uid::policy {
namespace {
#ifdef HMA_POLICY_TEST
constexpr char endpoint[] = "\0hma.uid.policy.test.v4.arm64";
#else
constexpr char endpoint[] = "\0hma.uid.policy.v4.arm64";
#endif
constexpr uint32_t version = 4;
constexpr int timeout_ms = 1000;
enum Command : char { Query='Q', Notify='N', Ping='P', Bootstrap='B' };
struct Request { uint32_t version, pid, tid, uid; };
struct Response { uint32_t version, count; };
std::mutex server_mutex;
int server_fd = -1;
uid_t trusted_uid() noexcept {
#ifdef HMA_POLICY_TEST
    return geteuid();
#else
    return 0; // Only processes still in privileged Zygote specialization.
#endif
}
bool peer(int fd, ucred& cred) noexcept {
    socklen_t size=sizeof(cred);
    return getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&cred,&size)==0 &&
           size==sizeof(cred) && cred.uid==trusted_uid();
}
// Use socket message syscalls rather than read/write, including partial transfers.
// Each complete frame has a single absolute deadline; malformed peers cannot pin a worker.
bool message(int fd, void* data, size_t size, bool sending) noexcept {
    timespec now{};
    if(clock_gettime(CLOCK_MONOTONIC,&now))return false;
    const int64_t deadline=int64_t(now.tv_sec)*1000+now.tv_nsec/1000000+timeout_ms;
    auto* bytes=static_cast<char*>(data);
    while(size) {
        if(clock_gettime(CLOCK_MONOTONIC,&now))return false;
        const int64_t remaining=deadline-(int64_t(now.tv_sec)*1000+now.tv_nsec/1000000);
        if(remaining<=0)return false;
        pollfd p{fd,static_cast<short>(sending?POLLOUT:POLLIN),0};
        int ready=poll(&p,1,int(remaining));
        if(ready<0&&errno==EINTR)continue;
        if(ready<=0)return false;
        ssize_t n=sending ? send(fd,bytes,size,MSG_NOSIGNAL|MSG_DONTWAIT)
                          : recv(fd,bytes,size,MSG_DONTWAIT);
        if(n<0&&(errno==EINTR||errno==EAGAIN))continue;
        if(n<=0)return false;
        size-=size_t(n);bytes+=n;
    }
    return true;
}
int connect_server() noexcept {
    const int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if(fd<0)return -1;
    sockaddr_un addr{};addr.sun_family=AF_UNIX;
    static_assert(sizeof(endpoint)<=sizeof(addr.sun_path));
    memcpy(addr.sun_path,endpoint,sizeof(endpoint)-1);
    const int result=connect(fd,reinterpret_cast<sockaddr*>(&addr),
        offsetof(sockaddr_un,sun_path)+sizeof(endpoint)-1);
    if(result<0) { close(fd);return -1; } // Local unavailable/backlogged service: leave app unchanged.
    ucred cred{};
    if(!peer(fd,cred)){close(fd);return -1;}
    return fd;
}
bool send_command(int fd,Command cmd) noexcept {
    char byte=cmd;
    return message(fd,&byte,1,true);
}
void serve(int fd) noexcept {
    ucred cred{};char cmd=0;
    if(!peer(fd,cred)||!message(fd,&cmd,1,false))return;
    if(cmd==Ping) { char ready='R';message(fd,&ready,1,true);return; }
    if(cmd==Notify) {
        // Existing v3 broker validates target identity again and owns listener custody.
        try { notification::companion(fd); } catch(...) {}
        return;
    }
    if(cmd!=Query)return;
    Request request{};
    if(!message(fd,&request,sizeof(request),false)||request.version!=version ||
       request.pid!=uint32_t(cred.pid)||request.tid!=request.pid ||
       !is_application_uid(request.uid))return;
    try {
        std::vector<uint32_t> rules;
        if(!read_rules(int(request.uid),rules))rules.clear();
        Response response{version,uint32_t(rules.size())};
        if(response.count>128||!message(fd,&response,sizeof(response),true))return;
        if(!rules.empty())message(fd,rules.data(),rules.size()*sizeof(uint32_t),true);
    }catch(...){}
}
std::atomic<unsigned> workers{0};
void* client_thread(void* opaque) {
    const int fd=int(reinterpret_cast<intptr_t>(opaque));
    serve(fd);close(fd);workers.fetch_sub(1,std::memory_order_release);return nullptr;
}
void* accept_thread(void*) {
    for(;;) {
        const int fd=accept4(server_fd,nullptr,nullptr,SOCK_CLOEXEC);
        if(fd<0){if(errno==EINTR)continue;break;}
        // Bound parallel slow clients and allocation pressure, including notification sessions.
        const unsigned n=workers.fetch_add(1,std::memory_order_acq_rel);
        if(n>=256){workers.fetch_sub(1,std::memory_order_release);close(fd);continue;}
        pthread_t thread{};
        if(pthread_create(&thread,nullptr,client_thread,reinterpret_cast<void*>(intptr_t(fd)))) {
            workers.fetch_sub(1,std::memory_order_release);close(fd);
        }else pthread_detach(thread);
    }
    return nullptr;
}
bool start_server() noexcept {
    std::lock_guard lock(server_mutex);
    if(server_fd>=0)return true;
    int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
    if(fd<0)return false;
    sockaddr_un addr{};addr.sun_family=AF_UNIX;memcpy(addr.sun_path,endpoint,sizeof(endpoint)-1);
    if(bind(fd,reinterpret_cast<sockaddr*>(&addr),offsetof(sockaddr_un,sun_path)+sizeof(endpoint)-1)) {
        close(fd);
        // Never displace an existing endpoint; reuse only a root-owned compatible service.
        const int existing=connect_server();if(existing<0)return false;
        char ready=0;const bool ok=send_command(existing,Ping)&&message(existing,&ready,1,false)&&ready=='R';
        close(existing);return ok;
    }
    if(listen(fd,64)){close(fd);return false;}
    server_fd=fd;pthread_t thread{};
    if(pthread_create(&thread,nullptr,accept_thread,nullptr)){server_fd=-1;close(fd);return false;}
    pthread_detach(thread);return true;
}
}
bool bootstrap(zygisk::Api* api) noexcept {
    if(!api)return false;
    const int fd=api->connectCompanion();
    if(fd<0)return false;
    char ready=0;const bool ok=send_command(fd,Bootstrap)&&message(fd,&ready,1,false)&&ready=='R';
    close(fd);return ok;
}
void companion_entry(int fd) {
    ucred cred{};char command=0;
    if(!peer(fd,cred)||!message(fd,&command,1,false)||command!=Bootstrap)return;
    char ready=start_server()?'R':'E';message(fd,&ready,1,true);
}
bool query(uint32_t uid,std::vector<uint32_t>& result) noexcept {
    result.clear();
    if(!is_application_uid(uid))return false;
    const int fd=connect_server();if(fd<0)return false;
    bool ok=false;
    try {
        Request request{version,uint32_t(getpid()),uint32_t(gettid()),uid};
        Response response{};
        if(send_command(fd,Query)&&message(fd,&request,sizeof(request),true)&&
           message(fd,&response,sizeof(response),false)&&response.version==version&&response.count<=128) {
            std::vector<uint32_t> rules(response.count);
            ok=rules.empty()||message(fd,rules.data(),rules.size()*sizeof(uint32_t),false);
            for(auto target:rules)
                if(target==uid||!same_application_user(target,uid))ok=false;
            if(ok)result=std::move(rules);
        }
    }catch(...){ok=false;}
    close(fd);return ok&&!result.empty();
}
int open_notification() noexcept {
    const int fd=connect_server();
    if(fd>=0&&!send_command(fd,Notify)){close(fd);return -1;}
    return fd;
}
}
