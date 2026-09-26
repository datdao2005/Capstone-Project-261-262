#include<stdio.h>
#include<sys/ptrace.h>
#include<sys/types.h>
#include<stdlib.h>
#include<unistd.h>

int main()
{
    pid_t child;
    child = fork();

    if(child == 0)
    {
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        char *child_argv[] = {"/bin/ls", NULL};
        execv("/bin/ls", child_argv);
    }

    else {
        int status;
        long long ins_count = 0;
        while(1)
        {
            //stop tracing if child terminated successfully
            wait(&status);
            if(WIFEXITED(status))
                break;

                ins_count++;
                ptrace(PTRACE_SINGLESTEP, child, NULL, NULL);
        }

    printf("\n%lld Instructions executed.\n", ins_count);

    }
    
    return 0;

}