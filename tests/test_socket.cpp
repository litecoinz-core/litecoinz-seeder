#include "netbase.h"
#include <cassert>
#include <chrono>
#include <iostream>
#include <poll.h>
#include <thread>
#include <vector>
using namespace std::chrono;
int main() {
    int pair[2]; assert(socketpair(AF_UNIX, SOCK_STREAM, 0, pair)==0);
    auto start=steady_clock::now();
    assert(SocketWait(pair[0],POLLIN,start+milliseconds(100))==0);
    assert(steady_clock::now()-start>=milliseconds(90));
    int sz=4096; assert(setsockopt(pair[0],SOL_SOCKET,SO_SNDBUF,&sz,sizeof(sz))==0);
    std::vector<char> big(2*1024*1024, 'x');
    start=steady_clock::now();
    assert(!SocketSendAll(pair[0],big.data(),big.size(),start+milliseconds(100)));
    assert(steady_clock::now()-start<seconds(2));
    close(pair[0]); close(pair[1]);
    int listener=socket(AF_INET,SOCK_STREAM,0); assert(listener>=0);
    sockaddr_in local{}; local.sin_family=AF_INET; local.sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    assert(bind(listener,reinterpret_cast<sockaddr*>(&local),sizeof(local))==0);
    assert(listen(listener,1)==0);
    socklen_t len=sizeof(local); assert(getsockname(listener,reinterpret_cast<sockaddr*>(&local),&len)==0);
    assert(SetProxy(NET_IPV4,CService(local)));
    std::thread proxy([&]{
        int sock=accept(listener,nullptr,nullptr); assert(sock>=0);
        char greet[3]; assert(recv(sock,greet,sizeof(greet),MSG_WAITALL)==3);
        assert(greet[0]==5 && greet[1]==1 && greet[2]==0);
        // Stall after partial greeting. The global deadline must still terminate.
        char reply=5; assert(send(sock,&reply,1,MSG_NOSIGNAL)==1);
        char ignored; assert(recv(sock,&ignored,1,0)==0);
        close(sock);
    });
    SOCKET out=INVALID_SOCKET;
    start=steady_clock::now();
    assert(!ConnectSocket(CService("51.195.103.81",29333),out,5000,start+milliseconds(150)));
    assert(out==INVALID_SOCKET && steady_clock::now()-start<seconds(2));
    proxy.join(); close(listener);
    std::cout << "PASS: monotonic poll/read/send deadlines, backpressure, partial SOCKS reply timeout\n";
}
