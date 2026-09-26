#include<stdio.h>
#include<unistd.h>

__attribute__((constructor))
void init()
{
    printf("\n[+] HELLO FROM MEMFD LIBRARY (PID: %d)\n", getpid());
    printf("[+] If you see this, the library is loaded from RAM.\n");
    sleep(100);

}