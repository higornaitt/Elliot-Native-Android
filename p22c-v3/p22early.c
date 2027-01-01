#define _GNU_SOURCE 1
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#ifndef P22_HOST_TEST
#include <jni.h>
#endif
#ifndef MAP_FIXED_NOREPLACE
#error "The build requires MAP_FIXED_NOREPLACE. No destructive fallback."
#endif

/* Only this library creates these three mappings. Never infer ownership from /proc. */
struct window { uint64_t at, size; };
static const struct window layout[3]={
    {0x7000000000ULL,0xa9f0000ULL},
    {0x7010000000ULL,0x10000000ULL},
    {0x7020000000ULL,0x100000ULL}
};
static unsigned held,claimed;
static int attempted,rc;
static char report[2048];
static uint64_t micros(void){
    struct timespec ts={0};
    clock_gettime(CLOCK_MONOTONIC,&ts);
    return (uint64_t)ts.tv_sec*1000000ULL+ts.tv_nsec/1000;
}
/* No paths, raw addresses, lines of maps, or content from the VMAs go into the report. */
static void conflicts(uint64_t at,uint64_t size){
    FILE *f=fopen("/proc/self/maps","r");
    unsigned hits=0,primary=0,reserve=0,webview=0,other=0;
    char line[1024];
    if(f){
        while(fgets(line,sizeof line,f)){
            unsigned long long a,b;
            if(sscanf(line,"%llx-%llx",&a,&b)!=2||a>=at+size||b<=at)continue;
            hits++;
            if(strstr(line,"[anon:scudo:primary_reserve]"))reserve++;
            else if(strstr(line,"[anon:scudo:primary]"))primary++;
            else if(strstr(line,"[anon:libwebview reservation]"))webview++;
            else other++;
        }
    }
    size_t used=strlen(report);
    snprintf(report+used,sizeof report-used,
        "P22C3 maps readable=%d overlaps=%u scudo_primary=%u scudo_reserve=%u webview=%u other=%u\n",
        f&&!ferror(f),hits,primary,reserve,webview,other);
    if(f)fclose(f);
}
static int reserve_all(const struct window *w){
    if(attempted)return rc;
    attempted=1;rc=99;
    int errors[3]={0},done=0;
    uint64_t times[3]={0},start=micros();
    /* Do not open maps, format text, initialize SDL or allocate a page table between calls. */
    for(int i=0;i<3;i++){
        void *want=(void *)(uintptr_t)w[i].at;
        void *p=mmap(want,w[i].size,PROT_NONE,
            MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE|MAP_FIXED_NOREPLACE,-1,0);
        int e=p==MAP_FAILED?errno:0;
        done=i+1;
        if(p==MAP_FAILED||p!=want){
            if(p!=MAP_FAILED){
                /* Older kernel ignored NOREPLACE: discard ONLY the fresh, off-target return. */
                munmap(p,w[i].size);
                e=ENOTSUP;
            }
            errors[i]=e;
            rc=e==EEXIST?97:99;
            times[i]=micros()-start;
            break;
        }
        held|=1u<<i;
        times[i]=micros()-start;
    }
    if(held==7)rc=0;
    snprintf(report,sizeof report,"P22C3 early rc=%d held=%u page=%ld\n",rc,held,sysconf(_SC_PAGESIZE));
    for(int i=0;i<done;i++){
        size_t used=strlen(report);
        snprintf(report+used,sizeof report-used,
            "P22C3 window type=%s bytes=%llu ok=%u errno=%d elapsed_us=%llu\n",
            i==0?"module":i==1?"kernel":"hostfn",(unsigned long long)w[i].size,
            (held>>i)&1u,errors[i],(unsigned long long)times[i]);
    }
    if(rc)conflicts(w[done-1].at,w[done-1].size);
    /* On failure any partial reservation stays inaccessible until this worker exits. */
    return rc;
}
/* Single consumer: invoked by the runtime under vm_lock, not exposed to Java as an address. */
__attribute__((visibility("default"))) int p22_take(uint64_t at,uint64_t size){
    if(held!=7||rc)return 0;
    for(int i=0;i<3;i++)if(layout[i].at==at&&layout[i].size==size){
        unsigned bit=1u<<i;
        if(claimed&bit)return 0;
        claimed|=bit;
        return 1;
    }
    return 0;
}
#ifndef P22_HOST_TEST
JNIEXPORT jint JNICALL Java_org_elliotnative_probe_P22Launch_reserve(JNIEnv *env,jclass cls){
    (void)env;(void)cls;
    return reserve_all(layout);
}
JNIEXPORT jstring JNICALL Java_org_elliotnative_probe_P22Launch_report(JNIEnv *env,jclass cls){
    (void)cls;
    return (*env)->NewStringUTF(env,report);
}
#else
/* Linux runner only. Use addresses from a disposable private test mapping, never the game layout. */
#include <assert.h>
int main(void){
    size_t n=(size_t)sysconf(_SC_PAGESIZE);
    unsigned char *base=mmap(NULL,3*n,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
    assert(base!=MAP_FAILED);
    base[n]=0x52;
    struct window test[3];
    for(int i=0;i<3;i++)test[i]=(struct window){(uintptr_t)(base+i*n),n};
    assert(munmap(base,n)==0);
    assert(reserve_all(test)==97&&held==1&&base[n]==0x52);
    assert(strstr(report,"type=kernel")&&strstr(report,"overlaps="));
    assert(!p22_take(layout[0].at,layout[0].size));
    assert(reserve_all(test)==97&&base[n]==0x52);
    assert(munmap(base,3*n)==0);
    attempted=0;held=0;
    assert(reserve_all(test)==0&&held==7);
    assert(munmap(base,3*n)==0);
    puts("P22C V3 synthetic NOREPLACE collision / original byte / clean reservation PASS");
    return 0;
}
#endif
