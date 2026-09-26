#include<stdlib.h>
#include<stdio.h>
#include<dlfcn.h>

typedef const char*(*greeting)();

int main(int argc, char*argv[]){
    if(argc < 2)
        return EXIT_FAILURE;
    
    void *handle = dlopen(argv[1], RTLD_LAZY);
    if(handle == NULL){
        fprintf(stderr, "error: %s\n", dlerror());
        return EXIT_FAILURE;
    }
    greeting g = dlsym(handle, "greeting");
    if(g == NULL){
        fprintf(stderr, "error%s\n", dlerror());
        return EXIT_FAILURE;
    }

    printf("%s from shared object\n", g());
    dlclose(handle);
}
