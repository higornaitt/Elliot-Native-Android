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
static uint64_t intersection(uint64_t a,uint64_t b,uint64_t lo,uint64_t n){
    uint64_t begin=a>lo?a:lo,end=b<lo+n?b:lo+n;
    return end>begin?end-begin:0;
}
static uint64_t micros(void){
    struct timespec ts={0};
    clock_gettime(CLOCK_MONOTONIC,&ts);
    return (uint64_t)ts.tv_sec*1000000ULL+ts.tv_nsec/1000;
}
/* No paths, raw addresses, lines of maps, or content from the VMAs go into the report. */
static void conflicts(uint64_t at,uint64_t size){
    FILE *f=fopen("/proc/self/maps","r");
    unsigned hits=0,primary=0,reserve=0,webview=0,other=0;
    uint64_t covered=0,main_bytes=0,sub_bytes=0,sdk_bytes=0;
    char line[1024];
    if(f){
        while(fgets(line,sizeof line,f)){
            unsigned long long a,b;
            if(sscanf(line,"%llx-%llx",&a,&b)!=2||a>=at+size||b<=at)continue;
            hits++;
            covered+=intersection(a,b,at,size);
            main_bytes+=intersection(a,b,0x7000000000ULL,0x9710000ULL);
            sub_bytes+=intersection(a,b,0x7009800000ULL,0x140000ULL);
            sdk_bytes+=intersection(a,b,0x7009a00000ULL,0xff0000ULL);
            if(strstr(line,"[anon:scudo:primary_reserve]"))reserve++;
            else if(strstr(line,"[anon:scudo:primary]"))primary++;
            else if(strstr(line,"[anon:libwebview reservation]"))webview++;
            else other++;
        }
    }
    size_t used=strlen(report);
    snprintf(report+used,sizeof report-used,
        "P22C4 maps readable=%d overlaps=%u scudo_primary=%u scudo_reserve=%u webview=%u other=%u\n"
        "P22C4 overlap_bytes window=%llu main=%llu subsdk0=%llu sdk=%llu\n",
        f&&!ferror(f),hits,primary,reserve,webview,other,(unsigned long long)covered,
        (unsigned long long)main_bytes,(unsigned long long)sub_bytes,(unsigned long long)sdk_bytes);
    if(f)fclose(f);
}
/* Diagnostic only. Never transfer these mappings to the fixed-address library or set held. */
static int probe_layout(const struct window *w,unsigned *mask){
    void *own[3]={MAP_FAILED,MAP_FAILED,MAP_FAILED};
    int first_error=0;
    *mask=0;
    for(int i=0;i<3;i++){
        void *want=(void *)(uintptr_t)w[i].at;
        own[i]=mmap(want,w[i].size,PROT_NONE,
            MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE|MAP_FIXED_NOREPLACE,-1,0);
        if(own[i]==want)*mask|=1u<<i;
        else if(!first_error)first_error=own[i]==MAP_FAILED?errno:ENOTSUP;
    }
    for(int i=0;i<3;i++)if(own[i]!=MAP_FAILED&&munmap(own[i],w[i].size)!=0)return -1;
    return first_error;
}
#ifndef P22_HOST_TEST
static void alternatives(void){
    /* Probe a complete hypothetical regenerated layout, including kernel and host functions. */
    const uint64_t targets[]={0x5000000000ULL,0x6000000000ULL};
    for(unsigned j=0;j<2;j++){
        struct window candidate[3];
        for(unsigned i=0;i<3;i++){
            candidate[i].at=targets[j]+(layout[i].at-layout[0].at);
            candidate[i].size=layout[i].size;
        }
        unsigned mask=0;
        int err=probe_layout(candidate,&mask);
        size_t used=strlen(report);
        snprintf(report+used,sizeof report-used,
            "P22C4 alternative slot=%u mask=%u errno=%d compatible=0 diagnostic_only=1\n",j+1,mask,err);
        if(err<0)break;
    }
}
#endif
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
    snprintf(report,sizeof report,"P22C4 early rc=%d held=%u page=%ld\n",rc,held,sysconf(_SC_PAGESIZE));
    for(int i=0;i<done;i++){
        size_t used=strlen(report);
        snprintf(report+used,sizeof report-used,
            "P22C4 window type=%s bytes=%llu ok=%u errno=%d elapsed_us=%llu\n",
            i==0?"module":i==1?"kernel":"hostfn",(unsigned long long)w[i].size,
            (held>>i)&1u,errors[i],(unsigned long long)times[i]);
    }
    if(rc)conflicts(w[done-1].at,w[done-1].size);
#ifndef P22_HOST_TEST
    if(rc==97)alternatives();
#endif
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
    assert(intersection(10,20,14,12)==6&&intersection(14,24,10,4)==0);
    unsigned mask=0;
    assert(probe_layout(test,&mask)==EEXIST&&mask==0&&base[n]==0x52);
    assert(munmap(base,n)==0);
    assert(probe_layout(test,&mask)==EEXIST&&mask==1&&base[n]==0x52&&held==0);
    assert(reserve_all(test)==97&&held==1&&base[n]==0x52);
    assert(strstr(report,"type=kernel")&&strstr(report,"overlaps="));
    assert(!p22_take(layout[0].at,layout[0].size));
    assert(reserve_all(test)==97&&base[n]==0x52);
    assert(munmap(base,3*n)==0);
    assert(probe_layout(test,&mask)==0&&mask==7&&held==1);
    attempted=0;held=0;
    assert(reserve_all(test)==0&&held==7);
    assert(munmap(base,3*n)==0);
    puts("P22C V4 NOREPLACE / overlap / temporary layouts / original byte / clean reservation PASS");
    return 0;
}
#endif
