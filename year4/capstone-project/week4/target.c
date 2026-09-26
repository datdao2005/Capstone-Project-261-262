#include<stdio.h>
#include<unistd.h>

int main()
{
    printf("[target] PID: %d\n", getpid());
    fflush(stdout);
    printf("wait a minute");

    while(1)
        sleep(1);
    
    return 0;
}