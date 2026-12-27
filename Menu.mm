#import <Foundation/Foundation.h>
#include <substrate.h>

void *(*orig_dlopen)(const char *path, int mode);
void *hacked_dlopen(const char *path, int mode) {
    if (path && strstr(path, "CheckNewDylib")) return NULL;
    return orig_dlopen(path, mode);
}

void (*orig_LoadSkin)(id self, SEL _cmd, int skinId);
void hacked_LoadSkin(id self, SEL _cmd, int skinId) {
    orig_LoadSkin(self, _cmd, 9999);
}

static bool (*orig_isAuthorized)(id self, SEL _cmd);
bool hacked_isAuthorized(id self, SEL _cmd) {
    return true;
}

static void __attribute__((constructor)) init() {
    MSHookFunction((void*)dlsym(RTLD_DEFAULT, "dlopen"), (void*)hacked_dlopen, (void**)&orig_dlopen);
    
    Class skinManager = objc_getClass("SkinManager");
    if (skinManager) {
        MSHookMessageEx(skinManager, @selector(LoadSkin:), (void*)hacked_LoadSkin, (void**)&orig_LoadSkin);
    }
    
    Class authClass = objc_getClass("OIDAuthState");
    if (authClass) {
        MSHookMessageEx(authClass, @selector(isAuthorized), (void*)hacked_isAuthorized, (void**)&orig_isAuthorized);
    }
}
