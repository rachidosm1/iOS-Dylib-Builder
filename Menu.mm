#import <Foundation/Foundation.h>
#include <substrate.h>
#include <dlfcn.h>
#include <objc/runtime.h>

void *(*orig_dlopen)(const char *path, int mode);
void *hacked_dlopen(const char *path, int mode) {
    if (path && strstr(path, "CheckNewDylib")) {
        return NULL;
    }
    return orig_dlopen(path, mode);
}

static bool (*orig_isAuthorized)(id self, SEL _cmd);
bool hacked_isAuthorized(id self, SEL _cmd) {
    return true;
}

static void __attribute__((constructor)) init() {
    MSHookFunction((void*)dlsym(RTLD_DEFAULT, "dlopen"), (void*)hacked_dlopen, (void**)&orig_dlopen);
    
    Class authClass = objc_getClass("OIDAuthState");
    if (authClass) {
        MSHookMessageEx(authClass, @selector(isAuthorized), (void*)hacked_isAuthorized, (void**)&orig_isAuthorized);
    }
}
