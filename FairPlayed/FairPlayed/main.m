// FairPlayed — FairPlay decryption research tool.
// Runs mremap_encrypted experiments from a regular sandboxed (sideloaded) app.
#import <UIKit/UIKit.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>
#include <zlib.h>
#include "fpcore.h"
#include "zipio.h"

#pragma mark - logging

static NSFileHandle *gLogFile;
static void (^gUILog)(NSString *);

static void FPLog(NSString *fmt, ...) NS_FORMAT_FUNCTION(1, 2);
static void FPLog(NSString *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    NSString *s = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);
    printf("%s\n", s.UTF8String); fflush(stdout);
    @synchronized ([NSFileHandle class]) {
        [gLogFile writeData:[[s stringByAppendingString:@"\n"] dataUsingEncoding:NSUTF8StringEncoding]];
    }
    if (gUILog) gUILog(s);
}

static void core_log(void *ctx, const char *msg) { FPLog(@"%s", msg); }

static NSString *DocsDir(void) { return NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject; }
static NSString *WorkDir(void) {
    return [NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, YES).firstObject stringByAppendingPathComponent:@"fpwork"];
}

#pragma mark - runner

@interface FPRunner : NSObject
+ (void)runEnvironment;
+ (void)probeInstalledAppsMatching:(NSString *)filter export:(BOOL)export;
+ (NSString *)processIPA:(NSString *)ipaPath;
+ (NSString *)processIPAInContainer:(NSString *)ipaPath;
+ (void)probeBundleWrite;
+ (NSString *)runtimeIngestIPA:(NSString *)ipaPath;
+ (NSString *)packIPA:(NSString *)ipaPath;
+ (void)processAllDocumentsIPAs;
+ (void)embeddedExperiment;
+ (void)embeddedExport;
+ (void)copyTree:(NSString *)src to:(NSString *)dst skipped:(NSMutableArray *)skipped;
@end

@implementation FPRunner

+ (NSArray<NSString *> *)machOsUnder:(NSString *)root {
    NSMutableArray *out = [NSMutableArray array];
    NSDirectoryEnumerator *en = [[NSFileManager defaultManager] enumeratorAtPath:root];
    for (NSString *rel in en) {
        NSString *p = [root stringByAppendingPathComponent:rel];
        NSDictionary *a = en.fileAttributes;
        if (![a.fileType isEqualToString:NSFileTypeRegular] || a.fileSize < 4096) continue;
        if (fp_is_macho(p.fileSystemRepresentation)) [out addObject:rel];
    }
    return out;
}

+ (void)logEnvironment {
    struct utsname u; uname(&u);
    FPLog(@"== FairPlayed %@ | %s | iOS %@ | pid %d | uid %d",
          NSBundle.mainBundle.infoDictionary[@"CFBundleShortVersionString"], u.machine,
          UIDevice.currentDevice.systemVersion, getpid(), getuid());
    FPLog(@"bundle: %@", NSBundle.mainBundle.bundlePath);
    FPLog(@"docs:   %@", DocsDir());
    for (NSString *d in @[@"/private/var/containers/Bundle/Application", @"/var/containers/Bundle/Application",
                          NSBundle.mainBundle.bundlePath.stringByDeletingLastPathComponent.stringByDeletingLastPathComponent]) {
        DIR *dir = opendir(d.fileSystemRepresentation);
        if (!dir) { FPLog(@"opendir(%@): %s", d, strerror(errno)); continue; }
        int n = 0; struct dirent *de; while ((de = readdir(dir))) n++;
        closedir(dir);
        FPLog(@"opendir(%@): OK, %d entries", d, n);
    }
}

// --- Installed apps (via LaunchServices private SPI) -------------------------------------------

+ (NSArray<NSDictionary *> *)installedApps {
    NSMutableArray *res = [NSMutableArray array];
    Class ws = NSClassFromString(@"LSApplicationWorkspace");
    id w = [ws respondsToSelector:@selector(defaultWorkspace)] ? [ws performSelector:@selector(defaultWorkspace)] : nil;
    NSArray *proxies = nil;
    for (NSString *sel in @[@"allInstalledApplications", @"allApplications"]) {
        if ([w respondsToSelector:NSSelectorFromString(sel)]) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Warc-performSelector-leaks"
            proxies = [w performSelector:NSSelectorFromString(sel)];
#pragma clang diagnostic pop
            FPLog(@"LSApplicationWorkspace.%@ -> %lu proxies", sel, (unsigned long)proxies.count);
            if (proxies.count) break;
        }
    }
    for (id p in proxies) {
        @try {
            NSString *bid = [p valueForKey:@"bundleIdentifier"];
            NSURL *url = [p valueForKey:@"bundleURL"];
            NSString *exe = [p valueForKey:@"bundleExecutable"];
            NSString *type = [p valueForKey:@"applicationType"];
            if (bid && url && exe) [res addObject:@{@"id": bid, @"path": url.path, @"exe": exe, @"type": type ?: @"?"}];
        } @catch (NSException *e) {}
    }
    // Enumeration is denied to unentitled apps on iOS 27; resolve explicitly named bundle IDs instead.
    NSString *targets = NSProcessInfo.processInfo.environment[@"FPD_TARGETS"];
    for (NSString *bid in [targets componentsSeparatedByString:@","]) {
        if (!bid.length) continue;
        NSDictionary *d = [self resolveBundleID:bid];
        if (d) [res addObject:d];
    }
    // Explicit installed .app paths (e.g. from `devicectl device install app` output).
    NSString *paths = NSProcessInfo.processInfo.environment[@"FPD_PATHS"];
    for (NSString *raw in [paths componentsSeparatedByString:@","]) {
        NSString *p = [raw stringByStandardizingPath];
        if (!p.length) continue;
        NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:[p stringByAppendingPathComponent:@"Info.plist"]];
        NSString *exe = info[@"CFBundleExecutable"] ?: p.lastPathComponent.stringByDeletingPathExtension;
        NSError *lsErr = nil;
        NSArray *ls = [NSFileManager.defaultManager contentsOfDirectoryAtPath:[p stringByAppendingPathComponent:@"SC_Info"] error:&lsErr];
        FPLog(@"FPD_PATHS %@: Info.plist readable=%d exe=%@ SC_Info=%@", p, info != nil, exe,
              ls ? [ls componentsJoinedByString:@","] : lsErr.localizedDescription);
        [res addObject:@{@"id": info[@"CFBundleIdentifier"] ?: p.lastPathComponent, @"path": p, @"exe": exe, @"type": @"Target"}];
    }
    return res;
}

+ (NSDictionary *)resolveBundleID:(NSString *)bid {
    NSString *path = nil, *exe = nil, *type = nil;
    Class proxyCls = NSClassFromString(@"LSApplicationProxy");
    if ([proxyCls respondsToSelector:@selector(applicationProxyForIdentifier:)]) {
        @try {
            id p = [proxyCls performSelector:@selector(applicationProxyForIdentifier:) withObject:bid];
            path = [[p valueForKey:@"bundleURL"] path];
            exe = [p valueForKey:@"bundleExecutable"];
            type = [p valueForKey:@"applicationType"];
            FPLog(@"LSApplicationProxy(%@): url=%@ exe=%@ type=%@ installed=%@", bid, path, exe, type,
                  [p respondsToSelector:NSSelectorFromString(@"isInstalled")] ? [p valueForKey:@"isInstalled"] : @"?");
        } @catch (NSException *e) { FPLog(@"LSApplicationProxy(%@): %@", bid, e.reason); }
    }
    Class recCls = NSClassFromString(@"LSApplicationRecord");
    SEL initSel = NSSelectorFromString(@"initWithBundleIdentifier:allowPlaceholder:error:");
    if (recCls && [recCls instancesRespondToSelector:initSel]) {
        @try {
            NSError *err = nil;
            // init consumes self and returns +1; spell that out so ARC does not over-release when it returns nil.
            typedef id (*LSRecInitFn)(__attribute__((ns_consumed)) id, SEL, NSString *, BOOL, NSError * __autoreleasing *)
                __attribute__((ns_returns_retained));
            LSRecInitFn initFn = (LSRecInitFn)[recCls instanceMethodForSelector:initSel];
            id r = initFn([recCls alloc], initSel, bid, NO, &err);
            NSURL *u = r ? [r valueForKey:@"URL"] : nil;
            NSURL *x = nil;
            @try { x = r ? [r valueForKey:@"executableURL"] : nil; } @catch (NSException *e) {}
            FPLog(@"LSApplicationRecord(%@): url=%@ exe=%@ err=%@", bid, u.path, x.path, err.localizedDescription);
            if (!path && u) path = u.path;
            if (!exe && x) exe = x.lastPathComponent;
        } @catch (NSException *e) { FPLog(@"LSApplicationRecord(%@): %@", bid, e.reason); }
    }
    if (path && !exe) {
        NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:[path stringByAppendingPathComponent:@"Info.plist"]];
        exe = info[@"CFBundleExecutable"];
        FPLog(@"  Info.plist readable=%d", info != nil);
    }
    if (!path || !exe) return nil;
    return @{@"id": bid, @"path": path, @"exe": exe, @"type": @"Target"};
}

+ (void)probeInstalledAppsMatching:(NSString *)filter export:(BOOL)export {
    FPLog(@"=== installed-app probe (filter=%@) ===", filter ?: @"<user apps>");
    NSArray *apps = [self installedApps];
    int readable = 0, encrypted = 0, decrypted = 0;
    for (NSDictionary *a in apps) {
        BOOL wanted = [a[@"type"] isEqualToString:@"Target"] ||
                      (filter.length ? [a[@"id"] containsString:filter] : [a[@"type"] isEqualToString:@"User"]);
        if (!wanted) continue;
        if ([a[@"id"] isEqualToString:NSBundle.mainBundle.bundleIdentifier]) continue;
        NSString *exe = [a[@"path"] stringByAppendingPathComponent:a[@"exe"]];
        int fd = open(exe.fileSystemRepresentation, O_RDONLY);
        int e = errno;
        FPLog(@"[%@] %@ type=%@ open=%s", a[@"id"], exe, a[@"type"], fd >= 0 ? "OK" : strerror(e));
        if (fd < 0) continue;
        close(fd); readable++;
        fp_slice_t sl[FP_MAX_SLICES]; int n = 0; char err[256];
        if (fp_parse(exe.fileSystemRepresentation, sl, FP_MAX_SLICES, &n, err, sizeof err) != 0 || n == 0) { FPLog(@"  parse: %s", err); continue; }
        if (!(sl[0].has_enc && sl[0].cryptid)) { FPLog(@"  not encrypted (cryptid=%u)", sl[0].cryptid); continue; }
        encrypted++;
        int modes[] = { FP_MODE_R_CID2, FP_MODE_RX_CID1, FP_MODE_R_CID1 };
        int ok = fp_probe_file(exe.fileSystemRepresentation, modes, 3, core_log, NULL);
        if (ok > 0) {
            decrypted++;
            if (export) [self exportInstalledApp:a];
        }
    }
    FPLog(@"=== installed-app probe done: %lu apps listed, %d readable, %d encrypted, %d decrypted ===",
          (unsigned long)apps.count, readable, encrypted, decrypted);
}

+ (void)exportInstalledApp:(NSDictionary *)a {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *work = [WorkDir() stringByAppendingPathComponent:a[@"id"]];
    [fm removeItemAtPath:work error:nil];
    NSString *appName = [a[@"path"] lastPathComponent];
    NSString *dst = [[work stringByAppendingPathComponent:@"Payload"] stringByAppendingPathComponent:appName];
    [fm createDirectoryAtPath:dst.stringByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:nil];
    NSError *err;
    if (![fm copyItemAtPath:a[@"path"] toPath:dst error:&err]) { FPLog(@"  copy bundle failed: %@", err); return; }
    int fails = 0;
    for (NSString *rel in [self machOsUnder:dst]) {
        NSString *src = [a[@"path"] stringByAppendingPathComponent:rel];
        NSString *out = [dst stringByAppendingPathComponent:rel];
        int r = fp_decrypt_file(src.fileSystemRepresentation, out.fileSystemRepresentation, core_log, NULL);
        FPLog(@"  %@: %s", rel, r == 0 ? "decrypted" : r == 1 ? "not encrypted" : "FAILED");
        if (r < 0) fails++;
    }
    NSString *ipa = [[DocsDir() stringByAppendingPathComponent:@"Decrypted"] stringByAppendingPathComponent:
                     [NSString stringWithFormat:@"%@%@.ipa", a[@"id"], fails ? @"-PARTIAL" : @"-decrypted"]];
    [fm createDirectoryAtPath:ipa.stringByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:nil];
    char zerr[512] = {0};
    if (zip_create_from_dir(work.fileSystemRepresentation, ipa.fileSystemRepresentation, zerr, sizeof zerr) == 0)
        FPLog(@"  wrote %@", ipa);
    else
        FPLog(@"  zip failed: %s", zerr);
}

// --- IPA files ----------------------------------------------------------------------------------

+ (void)pathVariantExperiment:(NSString *)exe appDir:(NSString *)appDir {
    // Does decryption depend on where the binary lives / on SC_Info being next to it?
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *base = [WorkDir() stringByAppendingPathComponent:@"variants"];
    [fm removeItemAtPath:base error:nil];
    NSString *exeName = exe.lastPathComponent;
    NSString *lone = [[base stringByAppendingPathComponent:@"lone"] stringByAppendingPathComponent:exeName];
    NSString *tmpApp = [NSTemporaryDirectory() stringByAppendingPathComponent:@"fpvariant/X.app"];
    [fm removeItemAtPath:tmpApp.stringByDeletingLastPathComponent error:nil];
    [fm createDirectoryAtPath:lone.stringByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:nil];
    [fm createDirectoryAtPath:tmpApp withIntermediateDirectories:YES attributes:nil error:nil];
    [fm copyItemAtPath:exe toPath:lone error:nil];
    [fm copyItemAtPath:exe toPath:[tmpApp stringByAppendingPathComponent:exeName] error:nil];
    NSString *sc = [appDir stringByAppendingPathComponent:@"SC_Info"];
    if ([fm fileExistsAtPath:sc]) [fm copyItemAtPath:sc toPath:[tmpApp stringByAppendingPathComponent:@"SC_Info"] error:nil];
    // C: X.app without SC_Info; D: plain (non-.app) directory with SC_Info; E: SC_Info with .sinf only.
    NSString *appNoSC = [base stringByAppendingPathComponent:@"C/Y.app"];
    NSString *plainSC = [base stringByAppendingPathComponent:@"D/plain"];
    NSString *sinfOnly = [base stringByAppendingPathComponent:@"E/Z.app"];
    for (NSString *d in @[appNoSC, plainSC, sinfOnly]) {
        [fm createDirectoryAtPath:d withIntermediateDirectories:YES attributes:nil error:nil];
        [fm copyItemAtPath:exe toPath:[d stringByAppendingPathComponent:exeName] error:nil];
    }
    if ([fm fileExistsAtPath:sc]) {
        [fm copyItemAtPath:sc toPath:[plainSC stringByAppendingPathComponent:@"SC_Info"] error:nil];
        NSString *e = [sinfOnly stringByAppendingPathComponent:@"SC_Info"];
        [fm createDirectoryAtPath:e withIntermediateDirectories:YES attributes:nil error:nil];
        NSString *sinf = [exeName stringByAppendingPathExtension:@"sinf"];
        [fm copyItemAtPath:[sc stringByAppendingPathComponent:sinf] toPath:[e stringByAppendingPathComponent:sinf] error:nil];
    }
    int modes[] = { FP_MODE_R_CID2 };
    NSArray *variants = @[
        @[@"A: binary alone, no SC_Info", lone],
        @[@"B: tmp/X.app + full SC_Info", [tmpApp stringByAppendingPathComponent:exeName]],
        @[@"C: Y.app without SC_Info", [appNoSC stringByAppendingPathComponent:exeName]],
        @[@"D: plain dir (no .app) + full SC_Info", [plainSC stringByAppendingPathComponent:exeName]],
        @[@"E: Z.app + SC_Info with .sinf only", [sinfOnly stringByAppendingPathComponent:exeName]],
    ];
    for (NSArray *v in variants) {
        FPLog(@"-- variant %@: %@", v[0], v[1]);
        fp_probe_file([v[1] fileSystemRepresentation], modes, 1, core_log, NULL);
    }
}

#pragma mark - runtime ingest (one build, any IPA)

// Probe: can a sideloaded app add files to its own installed bundle, and does the
// sandbox let it touch SC_Info paths there?
+ (void)probeBundleWrite {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *base = [[self embeddedRoot] stringByAppendingPathComponent:@"_probe"];
    [fm removeItemAtPath:base error:nil];
    NSError *err = nil;
    BOOL made = [fm createDirectoryAtPath:[base stringByAppendingPathComponent:@"SC_Info"]
              withIntermediateDirectories:YES attributes:nil error:&err];
    FPLog(@"[probe] mkdir in bundle: %d %@", made, err ? err.localizedDescription : @"");
    NSData *probe = [@"probe" dataUsingEncoding:NSUTF8StringEncoding];
    err = nil;
    BOOL plain = [probe writeToFile:[base stringByAppendingPathComponent:@"plain.bin"] options:0 error:&err];
    FPLog(@"[probe] bundle write plain: %d %@", plain, err ? err.localizedDescription : @"");
    err = nil;
    NSString *sinf = [base stringByAppendingPathComponent:@"SC_Info/probe.sinf"];
    BOOL wrote = [probe writeToFile:sinf options:0 error:&err];
    FPLog(@"[probe] bundle write SC_Info/probe.sinf: %d %@", wrote, err ? err.localizedDescription : @"");
    err = nil;
    NSData *back = wrote ? [NSData dataWithContentsOfFile:sinf options:0 error:&err] : nil;
    FPLog(@"[probe] bundle read SC_Info/probe.sinf: %d (%lu bytes) %@", back != nil,
          (unsigned long)back.length, err ? err.localizedDescription : @"");
    NSString *lnk = [base stringByAppendingPathComponent:@"SC_Info/linked.sinf"];
    unlink(lnk.fileSystemRepresentation);
    int lr = wrote ? link(sinf.fileSystemRepresentation, lnk.fileSystemRepresentation) : -1;
    FPLog(@"[probe] hardlink inside SC_Info: %d (%s)", lr, lr == 0 ? "ok" : strerror(errno));
    [fm removeItemAtPath:base error:nil];
}

// Extract the IPA straight into our own installed bundle, replicate the main SINF to
// the nested locations installd would populate, then decrypt every Mach-O from its
// in-bundle path. Nothing has to be embedded at build time.
+ (NSString *)runtimeIngestIPA:(NSString *)ipaPath {
    NSFileManager *fm = NSFileManager.defaultManager;
    [self probeBundleWrite];

    NSString *name = ipaPath.lastPathComponent.stringByDeletingPathExtension;
    FPLog(@"=== runtime ingest: %@ (%.1f MB) ===", ipaPath.lastPathComponent,
          [[fm attributesOfItemAtPath:ipaPath error:nil] fileSize] / 1048576.0);

    NSString *root = [self embeddedRoot];
    NSString *rt = [root stringByAppendingPathComponent:[@"rt-" stringByAppendingString:[[NSUUID UUID] UUIDString]]];
    [fm removeItemAtPath:rt error:nil];

    char err[512] = {0};
    if (zip_extract_all(ipaPath.fileSystemRepresentation, rt.fileSystemRepresentation, err, sizeof err) != 0) {
        FPLog(@"extract into bundle failed: %s", err);
        [fm removeItemAtPath:rt error:nil];
        return nil;
    }

    NSString *payload = [rt stringByAppendingPathComponent:@"Payload"];
    NSString *app = nil;
    for (NSString *f in [fm contentsOfDirectoryAtPath:payload error:nil]) if ([f.pathExtension isEqualToString:@"app"]) app = f;
    if (!app) { FPLog(@"no Payload/*.app"); [fm removeItemAtPath:rt error:nil]; return nil; }
    NSString *appDir = [payload stringByAppendingPathComponent:app];
    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:[appDir stringByAppendingPathComponent:@"Info.plist"]];
    FPLog(@"app: %@ id=%@ ver=%@", app, info[@"CFBundleIdentifier"], info[@"CFBundleShortVersionString"]);

    // Nested SC_Info dirs ship without their .sinf; installd normally replicates the main one.
    // link() avoids reading SC_Info content; NSData copy is the fallback if link is denied.
    NSDictionary *mp = [NSDictionary dictionaryWithContentsOfFile:[appDir stringByAppendingPathComponent:@"SC_Info/Manifest.plist"]];
    NSString *mainRel = [mp[@"SinfPaths"] firstObject];
    if (mainRel.length) {
        NSString *src = [appDir stringByAppendingPathComponent:mainRel];
        int linked = 0, copied = 0, failed = 0;
        for (id item in mp[@"SinfReplicationPaths"] ?: @[]) {
            if (![item isKindOfClass:NSString.class]) continue;
            NSString *rel = item;
            if ([rel hasPrefix:@"Watch/"] || [rel containsString:@".."]) continue;
            NSString *dst = [appDir stringByAppendingPathComponent:rel];
            if ([fm fileExistsAtPath:dst]) continue;
            [fm createDirectoryAtPath:dst.stringByDeletingLastPathComponent withIntermediateDirectories:YES attributes:nil error:nil];
            unlink(dst.fileSystemRepresentation);
            if (link(src.fileSystemRepresentation, dst.fileSystemRepresentation) == 0) { linked++; continue; }
            NSData *d = [NSData dataWithContentsOfFile:src];
            if (d && [d writeToFile:dst atomically:NO]) { copied++; continue; }
            failed++;
            FPLog(@"  SINF replicate failed: %@ (%s)", rel, strerror(errno));
        }
        FPLog(@"replicated SINF: %d linked, %d copied, %d failed", linked, copied, failed);
    }

    NSString *work = [WorkDir() stringByAppendingPathComponent:[@"rt-export-" stringByAppendingString:name]];
    [fm removeItemAtPath:work error:nil];
    NSString *appDst = [[work stringByAppendingPathComponent:@"Payload"] stringByAppendingPathComponent:app];
    NSMutableArray *skipped = [NSMutableArray array];
    [self copyTree:appDir to:appDst skipped:skipped];

    int dec = 0, plain = 0, fail = 0;
    NSMutableArray *failed = [NSMutableArray array];
    for (NSString *rel in [self machOsUnder:appDir]) @autoreleasepool {
        int r = fp_decrypt_file([appDir stringByAppendingPathComponent:rel].fileSystemRepresentation,
                                [appDst stringByAppendingPathComponent:rel].fileSystemRepresentation, core_log, NULL);
        if (r == 0) dec++; else if (r == 1) plain++; else { fail++; [failed addObject:rel]; }
        FPLog(@"  %@ %@", r == 0 ? @"[DECRYPTED]" : r == 1 ? @"[plain]    " : @"[FAILED]   ", rel);
    }

    NSString *outDir = [DocsDir() stringByAppendingPathComponent:@"Decrypted"];
    [fm createDirectoryAtPath:outDir withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *ipa = [outDir stringByAppendingPathComponent:[NSString stringWithFormat:@"%@%@.ipa", name, fail ? @"-PARTIAL" : @"-decrypted"]];
    [fm removeItemAtPath:ipa error:nil];
    char zerr[512] = {0};
    int zr = zip_create_from_dir(work.fileSystemRepresentation, ipa.fileSystemRepresentation, zerr, sizeof zerr);
    [fm removeItemAtPath:work error:nil];
    [fm removeItemAtPath:rt error:nil];
    FPLog(@"=== %@: %d decrypted, %d not encrypted, %d failed%@; %@ ===", name, dec, plain, fail,
          fail ? [NSString stringWithFormat:@" (%@)", [failed componentsJoinedByString:@", "]] : @"",
          zr == 0 ? [@"wrote " stringByAppendingString:ipa.lastPathComponent] : [NSString stringWithFormat:@"zip failed: %s", zerr]);
    return zr == 0 ? ipa : nil;
}

#pragma mark - on-phone packer: self bundle + embedded payload -> Documents/FairPlayed-<Name>.ipa

typedef struct {
    char name[1024];
    uint16_t method, dtime, ddate;
    uint32_t crc, ext;
    uint64_t csize, usize, loff;
} fp_src_entry_t;

typedef struct {
    char name[1024];
    uint16_t method, dtime, ddate;
    uint32_t crc, ext;
    uint64_t csize, usize, off;
} fp_out_entry_t;

typedef struct {
    fp_out_entry_t *v;
    size_t n, cap;
} fp_out_vec;

static uint16_t fpz_rd16(const uint8_t *p) { return (uint16_t)(p[0] | p[1] << 8); }
static uint32_t fpz_rd32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
static uint64_t fpz_rd64(const uint8_t *p) { return (uint64_t)fpz_rd32(p) | (uint64_t)fpz_rd32(p + 4) << 32; }
static void fpz_put16(NSMutableData *d, uint16_t v) { uint8_t b[2] = {(uint8_t)v, (uint8_t)(v >> 8)}; [d appendBytes:b length:2]; }
static void fpz_put32(NSMutableData *d, uint32_t v) {
    uint8_t b[4] = {(uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24)};
    [d appendBytes:b length:4];
}

static NSData *FPReadAt(NSFileHandle *h, uint64_t off, size_t len) {
    @try { [h seekToFileOffset:off]; return [h readDataOfLength:len]; } @catch (NSException *e) { return nil; }
}

static NSData *FPInflateRaw(NSData *in, NSUInteger expected) {
    if (!in.length || !expected) return nil;
    NSMutableData *out = [NSMutableData dataWithLength:expected];
    if (!out) return nil;
    z_stream zs;
    memset(&zs, 0, sizeof zs);
    if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) return nil;
    zs.next_in = (Bytef *)in.bytes;
    zs.avail_in = (uInt)in.length;
    zs.next_out = out.mutableBytes;
    zs.avail_out = (uInt)out.length;
    int zr = inflate(&zs, Z_FINISH);
    size_t total = (size_t)zs.total_out;
    inflateEnd(&zs);
    if (zr != Z_STREAM_END) return nil;
    out.length = total;
    return out;
}

static int FPReadCentralDirectory(NSFileHandle *fh, uint64_t fileSize, fp_src_entry_t **out, size_t *outCount) {
    size_t tail = fileSize < (65557 + 22) ? (size_t)fileSize : (65557 + 22);
    NSData *tb = FPReadAt(fh, fileSize - tail, tail);
    if (tb.length != tail) return -1;
    const uint8_t *t = tb.bytes;
    long eo = -1;
    for (long i = (long)tail - 22; i >= 0; i--) if (fpz_rd32(t + i) == 0x06054b50) { eo = i; break; }
    if (eo < 0) return -1;
    uint64_t entries = fpz_rd16(t + eo + 10), cdSize = fpz_rd32(t + eo + 12), cdOff = fpz_rd32(t + eo + 16);
    uint64_t eocdAbs = fileSize - tail + (uint64_t)eo;
    if (eocdAbs >= 20) {
        NSData *loc = FPReadAt(fh, eocdAbs - 20, 20);
        if (loc.length == 20 && fpz_rd32(loc.bytes) == 0x07064b50) {
            NSData *z = FPReadAt(fh, fpz_rd64((const uint8_t *)loc.bytes + 8), 56);
            if (z.length == 56 && fpz_rd32(z.bytes) == 0x06064b50) {
                entries = fpz_rd64((const uint8_t *)z.bytes + 32);
                cdSize = fpz_rd64((const uint8_t *)z.bytes + 40);
                cdOff = fpz_rd64((const uint8_t *)z.bytes + 48);
            }
        }
    }
    if (!entries || cdSize > (512ull << 20) || cdOff + cdSize > fileSize) return -1;
    NSData *cdD = FPReadAt(fh, cdOff, (size_t)cdSize);
    if (cdD.length != cdSize) return -1;
    const uint8_t *cd = cdD.bytes;

    fp_src_entry_t *arr = calloc((size_t)entries, sizeof *arr);
    if (!arr) return -1;
    size_t n = 0;
    uint64_t p = 0;
    for (uint64_t i = 0; i < entries; i++) {
        if (p + 46 > cdSize || fpz_rd32(cd + p) != 0x02014b50) break;
        const uint8_t *e = cd + p;
        uint16_t method = fpz_rd16(e + 10), dtime = fpz_rd16(e + 12), ddate = fpz_rd16(e + 14);
        uint32_t crc = fpz_rd32(e + 16);
        uint64_t csize = fpz_rd32(e + 20), usize = fpz_rd32(e + 24);
        uint16_t nlen = fpz_rd16(e + 28), xlen = fpz_rd16(e + 30), clen = fpz_rd16(e + 32);
        uint32_t ext = fpz_rd32(e + 38);
        uint64_t loff = fpz_rd32(e + 42);
        if (p + 46 + nlen + xlen + clen > cdSize) break;
        const uint8_t *x = e + 46 + nlen, *xe = x + xlen;
        while (x + 4 <= xe) {
            uint16_t id = fpz_rd16(x), sz = fpz_rd16(x + 2);
            if (x + 4 + sz > xe) break;
            if (id == 0x0001) {
                const uint8_t *q = x + 4, *qe = q + sz;
                if (usize == 0xFFFFFFFF && q + 8 <= qe) { usize = fpz_rd64(q); q += 8; }
                if (csize == 0xFFFFFFFF && q + 8 <= qe) { csize = fpz_rd64(q); q += 8; }
                if (loff == 0xFFFFFFFF && q + 8 <= qe) { loff = fpz_rd64(q); q += 8; }
            }
            x += 4 + sz;
        }
        size_t nl = nlen < sizeof arr[n].name - 1 ? nlen : sizeof arr[n].name - 1;
        memcpy(arr[n].name, e + 46, nl);
        arr[n].name[nl] = 0;
        arr[n].method = method; arr[n].dtime = dtime; arr[n].ddate = ddate;
        arr[n].crc = crc; arr[n].ext = ext;
        arr[n].csize = csize; arr[n].usize = usize; arr[n].loff = loff;
        n++;
        p += 46 + nlen + xlen + clen;
    }
    *out = arr;
    *outCount = n;
    return 0;
}

static BOOL FPZipDataOffset(NSFileHandle *fh, const fp_src_entry_t *e, uint64_t *dataOff) {
    NSData *lh = FPReadAt(fh, e->loff, 30);
    if (lh.length != 30 || fpz_rd32(lh.bytes) != 0x04034b50) return NO;
    const uint8_t *l = lh.bytes;
    *dataOff = e->loff + 30 + fpz_rd16(l + 26) + fpz_rd16(l + 28);
    return YES;
}

static NSData *FPZipEntryData(NSFileHandle *fh, const fp_src_entry_t *ents, size_t nents, const char *want) {
    for (size_t i = 0; i < nents; i++) {
        if (strcmp(ents[i].name, want) != 0) continue;
        uint64_t dataOff = 0;
        if (!FPZipDataOffset(fh, &ents[i], &dataOff)) return nil;
        NSData *raw = FPReadAt(fh, dataOff, (size_t)ents[i].csize);
        if (!raw || raw.length != (NSUInteger)ents[i].csize) return nil;
        if (ents[i].method == 0) return [raw subdataWithRange:NSMakeRange(0, (NSUInteger)ents[i].usize)];
        if (ents[i].method == 8) return FPInflateRaw(raw, (NSUInteger)ents[i].usize);
        return nil;
    }
    return nil;
}

static uint64_t FPWriteLocal(NSFileHandle *out, const char *name, uint16_t method, uint16_t dtime,
                             uint16_t ddate, uint32_t crc, uint64_t csize, uint64_t usize) {
    uint64_t off = [out offsetInFile];
    NSMutableData *h = [NSMutableData data];
    fpz_put32(h, 0x04034b50); fpz_put16(h, 20); fpz_put16(h, 0x0800); fpz_put16(h, method);
    fpz_put16(h, dtime); fpz_put16(h, ddate);
    fpz_put32(h, crc); fpz_put32(h, (uint32_t)csize); fpz_put32(h, (uint32_t)usize);
    fpz_put16(h, (uint16_t)strlen(name)); fpz_put16(h, 0);
    [h appendBytes:name length:strlen(name)];
    [out writeData:h];
    return off;
}

static BOOL FPCopyRange(NSFileHandle *src, uint64_t off, uint64_t len, NSFileHandle *dst) {
    @try {
        [src seekToFileOffset:off];
        uint64_t left = len;
        while (left) {
            uint64_t n = left > (4u << 20) ? (4u << 20) : left;
            NSData *d = [src readDataOfLength:(NSUInteger)n];
            if (d.length != (NSUInteger)n) return NO;
            [dst writeData:d];
            left -= n;
        }
    } @catch (NSException *e) { return NO; }
    return YES;
}

static fp_out_entry_t *FPVecPush(fp_out_vec *wv, const char *name) {
    if (wv->n == wv->cap) {
        wv->cap = wv->cap ? wv->cap * 2 : 64;
        wv->v = realloc(wv->v, wv->cap * sizeof *wv->v);
    }
    fp_out_entry_t *w = &wv->v[wv->n++];
    memset(w, 0, sizeof *w);
    snprintf(w->name, sizeof w->name, "%s", name);
    return w;
}

+ (NSString *)packIPA:(NSString *)targetIpaPath {
    NSFileManager *fm = NSFileManager.defaultManager;
    FPLog(@"=== pack: %@ ===", targetIpaPath.lastPathComponent);

    NSFileHandle *src = [NSFileHandle fileHandleForReadingAtPath:targetIpaPath];
    if (!src) { FPLog(@"cannot open %@", targetIpaPath); return nil; }
    uint64_t fsz = [src seekToEndOfFile];

    fp_src_entry_t *ents = NULL;
    size_t nents = 0;
    if (FPReadCentralDirectory(src, fsz, &ents, &nents) != 0) {
        FPLog(@"bad zip central directory");
        [src closeFile];
        return nil;
    }

    NSString *appDirName = nil, *manifestName = nil;
    for (size_t i = 0; i < nents; i++) {
        if (strncmp(ents[i].name, "Payload/", 8) != 0) continue;
        NSString *nm = [NSString stringWithUTF8String:ents[i].name];
        NSString *rest = [nm substringFromIndex:8];
        NSRange slash = [rest rangeOfString:@"/"];
        if (slash.location == NSNotFound) continue;
        NSString *first = [rest substringToIndex:slash.location];
        if (![first.pathExtension isEqualToString:@"app"]) continue;
        appDirName = first;
        NSString *r2 = [rest substringFromIndex:slash.location + 1];
        if ([r2 isEqualToString:@"SC_Info/Manifest.plist"]) manifestName = nm;
        if (appDirName && manifestName) break;
    }
    if (!appDirName) {
        FPLog(@"no Payload/*.app in zip");
        free(ents); [src closeFile];
        return nil;
    }
    NSString *appName = appDirName.stringByDeletingPathExtension;
    FPLog(@"target: %@ (%@)", appDirName, appName);

    NSDictionary *manifest = nil;
    if (manifestName) {
        NSData *md = FPZipEntryData(src, ents, nents, manifestName.UTF8String);
        if (md.length) {
            id pl = [NSPropertyListSerialization propertyListWithData:md options:0 format:NULL error:nil];
            if ([pl isKindOfClass:NSDictionary.class]) manifest = pl;
        }
    }
    NSString *sinfRel = nil;
    NSArray *replPaths = @[];
    if (manifest) {
        id sp = manifest[@"SinfPaths"];
        if ([sp isKindOfClass:NSArray.class]) {
            id s0 = [sp firstObject];
            if ([s0 isKindOfClass:NSString.class]) sinfRel = s0;
        }
        id rp = manifest[@"SinfReplicationPaths"];
        if ([rp isKindOfClass:NSArray.class]) replPaths = rp;
    }
    NSString *exeName = appName;
    NSString *bundleID = @"?";
    {
        char ipath[1024];
        snprintf(ipath, sizeof ipath, "Payload/%s/Info.plist", appDirName.UTF8String);
        NSData *ip = FPZipEntryData(src, ents, nents, ipath);
        if (ip.length) {
            id pl = [NSPropertyListSerialization propertyListWithData:ip options:0 format:NULL error:nil];
            if ([pl isKindOfClass:NSDictionary.class]) {
                if ([pl[@"CFBundleExecutable"] isKindOfClass:NSString.class]) exeName = pl[@"CFBundleExecutable"];
                if ([pl[@"CFBundleIdentifier"] isKindOfClass:NSString.class]) bundleID = pl[@"CFBundleIdentifier"];
            }
        }
        if (!sinfRel.length) sinfRel = [NSString stringWithFormat:@"SC_Info/%@.sinf", exeName];
        FPLog(@"bundle id=%@ exe=%@ sinf=%@ repl=%lu", bundleID, exeName, sinfRel, (unsigned long)replPaths.count);
    }

    NSString *outIpa = [DocsDir() stringByAppendingPathComponent:[NSString stringWithFormat:@"FairPlayed-%@.ipa", appName]];
    [fm removeItemAtPath:outIpa error:nil];
    if (![fm createFileAtPath:outIpa contents:nil attributes:nil]) {
        FPLog(@"cannot create %@", outIpa);
        free(ents); [src closeFile];
        return nil;
    }
    NSFileHandle *out = [NSFileHandle fileHandleForWritingAtPath:outIpa];
    if (!out) {
        FPLog(@"cannot write %@", outIpa);
        free(ents); [src closeFile];
        return nil;
    }

    fp_out_vec wv = {0};
    BOOL ok = YES;

    // 1. helper app files (stored, tiny) except _CodeSignature / EmbeddedPayload / SC_Info
    {
        NSString *helperRoot = NSBundle.mainBundle.bundlePath;
        NSDirectoryEnumerator *en = [fm enumeratorAtPath:helperRoot];
        for (NSString *rel in en) {
            if ([rel isEqualToString:@"_CodeSignature"] || [rel hasPrefix:@"_CodeSignature/"] ||
                [rel isEqualToString:@"EmbeddedPayload"] || [rel hasPrefix:@"EmbeddedPayload/"] ||
                [rel isEqualToString:@"SC_Info"] || [rel hasPrefix:@"SC_Info/"]) continue;
            NSDictionary *a = en.fileAttributes;
            if (![a.fileType isEqualToString:NSFileTypeRegular]) continue;
            NSData *d = [NSData dataWithContentsOfFile:[helperRoot stringByAppendingPathComponent:rel]];
            if (!d) { FPLog(@"skip unreadable helper file %@", rel); continue; }
            char nm[1024];
            snprintf(nm, sizeof nm, "Payload/FairPlayed.app/%s", rel.UTF8String);
            uint32_t crc = (uint32_t)crc32(crc32(0, Z_NULL, 0), d.bytes, (uInt)d.length);
            uint16_t ddate = (uint16_t)((1 << 5) | 1);
            uint64_t off = FPWriteLocal(out, nm, 0, 0, ddate, crc, d.length, d.length);
            [out writeData:d];
            fp_out_entry_t *w = FPVecPush(&wv, nm);
            w->method = 0; w->crc = crc; w->csize = w->usize = d.length; w->off = off;
            w->ddate = ddate;
            w->ext = (uint32_t)([a[NSFilePosixPermissions] unsignedShortValue] << 16);
        }
    }

    // 2. payload entries: raw copy from the target IPA (compressed streams copied as-is)
    const char *srcPrefix = [NSString stringWithFormat:@"Payload/%@/", appDirName].UTF8String;
    size_t srcPrefixLen = strlen(srcPrefix);
    const fp_src_entry_t *sinfEnt = NULL;
    uint64_t sinfDataOff = 0;
    for (size_t i = 0; i < nents && ok; i++) {
        const char *cn = ents[i].name;
        size_t nl = strlen(cn);
        if (nl == 0 || cn[nl - 1] == '/') continue;
        if (strncmp(cn, "__MACOSX/", 9) == 0) continue;
        if (strncmp(cn, srcPrefix, srcPrefixLen) != 0) continue;
        const char *rest = cn + srcPrefixLen;
        if (strncmp(rest, "Watch/", 6) == 0) continue;
        if (ents[i].csize > 0xFFFFFFFEull || ents[i].usize > 0xFFFFFFFEull) {
            FPLog(@"entry too large for compact zip: %s", cn);
            ok = NO;
            break;
        }
        uint64_t dataOff = 0;
        if (!FPZipDataOffset(src, &ents[i], &dataOff)) { FPLog(@"bad local header: %s", cn); ok = NO; break; }
        char on[1024];
        snprintf(on, sizeof on, "Payload/FairPlayed.app/EmbeddedPayload/%s/%s", appName.UTF8String, rest);
        uint64_t off = FPWriteLocal(out, on, ents[i].method, ents[i].dtime, ents[i].ddate,
                                    ents[i].crc, ents[i].csize, ents[i].usize);
        if (!FPCopyRange(src, dataOff, ents[i].csize, out)) { FPLog(@"copy failed: %s", cn); ok = NO; break; }
        fp_out_entry_t *w = FPVecPush(&wv, on);
        w->method = ents[i].method; w->dtime = ents[i].dtime; w->ddate = ents[i].ddate;
        w->crc = ents[i].crc; w->ext = ents[i].ext;
        w->csize = ents[i].csize; w->usize = ents[i].usize; w->off = off;
        if (strcmp(rest, sinfRel.UTF8String) == 0) { sinfEnt = &ents[i]; sinfDataOff = dataOff; }
    }

    // 3. replicate the main SINF into the nested locations installd normally populates
    int replAdded = 0;
    if (ok && sinfEnt) {
        for (NSString *rp in replPaths) {
            if (![rp isKindOfClass:NSString.class]) continue;
            if (!rp.length || [rp hasPrefix:@"/"] || [rp hasPrefix:@"Watch/"] || [rp containsString:@".."]) continue;
            char on[1024];
            snprintf(on, sizeof on, "Payload/FairPlayed.app/EmbeddedPayload/%s/%s", appName.UTF8String, rp.UTF8String);
            BOOL exists = NO;
            for (size_t k = 0; k < wv.n; k++) if (strcmp(wv.v[k].name, on) == 0) { exists = YES; break; }
            if (exists) continue;
            uint64_t off = FPWriteLocal(out, on, sinfEnt->method, sinfEnt->dtime, sinfEnt->ddate,
                                        sinfEnt->crc, sinfEnt->csize, sinfEnt->usize);
            if (!FPCopyRange(src, sinfDataOff, sinfEnt->csize, out)) { FPLog(@"replicate copy failed: %@", rp); ok = NO; break; }
            fp_out_entry_t *w = FPVecPush(&wv, on);
            w->method = sinfEnt->method; w->dtime = sinfEnt->dtime; w->ddate = sinfEnt->ddate;
            w->crc = sinfEnt->crc; w->ext = sinfEnt->ext;
            w->csize = sinfEnt->csize; w->usize = sinfEnt->usize; w->off = off;
            replAdded++;
        }
    } else if (ok) {
        FPLog(@"warning: main SINF entry not found in zip (%@)", sinfRel);
    }

    // 4. central directory + EOCD
    if (ok) {
        uint64_t cdStart = [out offsetInFile];
        for (size_t i = 0; i < wv.n; i++) {
            fp_out_entry_t *e = &wv.v[i];
            NSMutableData *h = [NSMutableData data];
            fpz_put32(h, 0x02014b50); fpz_put16(h, (3 << 8) | 45); fpz_put16(h, 20);
            fpz_put16(h, 0x0800); fpz_put16(h, e->method);
            fpz_put16(h, e->dtime); fpz_put16(h, e->ddate);
            fpz_put32(h, e->crc); fpz_put32(h, (uint32_t)e->csize); fpz_put32(h, (uint32_t)e->usize);
            size_t nl = strlen(e->name);
            fpz_put16(h, (uint16_t)nl); fpz_put16(h, 0); fpz_put16(h, 0); fpz_put16(h, 0); fpz_put16(h, 0);
            fpz_put32(h, e->ext); fpz_put32(h, (uint32_t)e->off);
            [h appendBytes:e->name length:nl];
            [out writeData:h];
        }
        uint64_t cdEnd = [out offsetInFile], cdSz = cdEnd - cdStart;
        if (wv.n >= 0xFFFF || cdStart >= 0xFFFFFFFFull || cdSz >= 0xFFFFFFFFull) {
            FPLog(@"archive too large for compact output (%lu entries)", (unsigned long)wv.n);
            ok = NO;
        } else {
            NSMutableData *h = [NSMutableData data];
            fpz_put32(h, 0x06054b50); fpz_put16(h, 0); fpz_put16(h, 0);
            fpz_put16(h, (uint16_t)wv.n); fpz_put16(h, (uint16_t)wv.n);
            fpz_put32(h, (uint32_t)cdSz); fpz_put32(h, (uint32_t)cdStart); fpz_put16(h, 0);
            [out writeData:h];
        }
    }
    [out closeFile];
    [src closeFile];
    free(ents);

    if (!ok) {
        [fm removeItemAtPath:outIpa error:nil];
        FPLog(@"pack failed");
        free(wv.v);
        return nil;
    }
    uint64_t outSize = [[fm attributesOfItemAtPath:outIpa error:nil] fileSize];
    FPLog(@"=== packed %@: %.1f MB, %lu entries, %d SINF replicated ===",
          outIpa.lastPathComponent, outSize / 1048576.0, (unsigned long)wv.n, replAdded);
    free(wv.v);
    return outIpa;
}

+ (NSString *)processIPA:(NSString *)ipaPath {
    return [self packIPA:ipaPath];
}

+ (NSString *)processIPAInContainer:(NSString *)ipaPath {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *name = ipaPath.lastPathComponent.stringByDeletingPathExtension;
    FPLog(@"=== IPA: %@ (%.1f MB) ===", ipaPath.lastPathComponent,
          [[fm attributesOfItemAtPath:ipaPath error:nil] fileSize] / 1048576.0);
    NSString *work = [WorkDir() stringByAppendingPathComponent:name];
    [fm removeItemAtPath:work error:nil];
    [fm createDirectoryAtPath:work withIntermediateDirectories:YES attributes:nil error:nil];
    char err[512] = {0};
    if (zip_extract_all(ipaPath.fileSystemRepresentation, work.fileSystemRepresentation, err, sizeof err) != 0) {
        FPLog(@"extract failed: %s", err); return nil;
    }
    NSString *payload = [work stringByAppendingPathComponent:@"Payload"];
    NSString *app = nil;
    for (NSString *f in [fm contentsOfDirectoryAtPath:payload error:nil]) if ([f.pathExtension isEqualToString:@"app"]) app = f;
    if (!app) { FPLog(@"no Payload/*.app"); return nil; }
    NSString *appDir = [payload stringByAppendingPathComponent:app];
    NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:[appDir stringByAppendingPathComponent:@"Info.plist"]];
    NSString *mainExe = [appDir stringByAppendingPathComponent:info[@"CFBundleExecutable"] ?: app.stringByDeletingPathExtension];
    FPLog(@"app: %@ id=%@ ver=%@ SC_Info=%@", app, info[@"CFBundleIdentifier"], info[@"CFBundleShortVersionString"],
          [fm contentsOfDirectoryAtPath:[appDir stringByAppendingPathComponent:@"SC_Info"] error:nil]);

    FPLog(@"-- main executable, all modes, in extracted bundle:");
    int modes[] = { FP_MODE_R_CID2, FP_MODE_RX_CID1, FP_MODE_R_CID1 };
    int ok = fp_probe_file(mainExe.fileSystemRepresentation, modes, 3, core_log, NULL);
    if (NSProcessInfo.processInfo.environment[@"FPD_VARIANTS"]) [self pathVariantExperiment:mainExe appDir:appDir];
    if (ok <= 0) { FPLog(@"=== main executable NOT decrypted; not exporting ==="); return nil; }

    int fails = 0, done = 0;
    for (NSString *rel in [self machOsUnder:appDir]) {
        NSString *p = [appDir stringByAppendingPathComponent:rel];
        NSString *tmp = [p stringByAppendingString:@".fpdec"];
        int r = fp_decrypt_file(p.fileSystemRepresentation, tmp.fileSystemRepresentation, core_log, NULL);
        if (r == 0) { rename(tmp.fileSystemRepresentation, p.fileSystemRepresentation); done++; }
        else unlink(tmp.fileSystemRepresentation);
        if (r < 0) fails++;
        FPLog(@"  %@: %s", rel, r == 0 ? "decrypted" : r == 1 ? "not encrypted" : "FAILED");
    }
    NSString *outDir = [DocsDir() stringByAppendingPathComponent:@"Decrypted"];
    [fm createDirectoryAtPath:outDir withIntermediateDirectories:YES attributes:nil error:nil];
    NSString *ipa = [outDir stringByAppendingPathComponent:[NSString stringWithFormat:@"%@%@.ipa", name, fails ? @"-PARTIAL" : @"-decrypted"]];
    if (zip_create_from_dir(work.fileSystemRepresentation, ipa.fileSystemRepresentation, err, sizeof err) != 0) {
        FPLog(@"zip failed: %s", err); return nil;
    }
    [fm removeItemAtPath:work error:nil];
    FPLog(@"=== wrote %@ (%d binaries decrypted, %d failed) ===", ipa.lastPathComponent, done, fails);
    return ipa;
}

// fairplayd reads <dir of binary>/SC_Info/<exe>.sinf, and System Policy denies it access to app data
// containers. Test locations fairplayd can read: our own (installed) bundle, reached directly or via symlinks.
+ (NSString *)embeddedRoot {
    return [NSBundle.mainBundle.resourcePath stringByAppendingPathComponent:@"EmbeddedPayload"];
}

+ (void)embeddedExperiment {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *root = [self embeddedRoot];
    NSArray *names = [fm contentsOfDirectoryAtPath:root error:nil];
    FPLog(@"=== embedded-payload experiment: %@ (%lu entries) ===", root, (unsigned long)names.count);
    int modes3[] = { FP_MODE_R_CID2, FP_MODE_RX_CID1, FP_MODE_R_CID1 };
    int modes1[] = { FP_MODE_R_CID2 };
    NSString *outDir = [DocsDir() stringByAppendingPathComponent:@"Decrypted"];
    [fm createDirectoryAtPath:outDir withIntermediateDirectories:YES attributes:nil error:nil];
    for (NSString *name in names) {
        NSString *dir = [root stringByAppendingPathComponent:name];
        NSDictionary *pinfo = [NSDictionary dictionaryWithContentsOfFile:[dir stringByAppendingPathComponent:@"Info.plist"]];
        NSString *exeName = pinfo[@"CFBundleExecutable"] ?: name;
        NSString *exe = [dir stringByAppendingPathComponent:exeName];
        NSString *sc = [dir stringByAppendingPathComponent:@"SC_Info"];
        BOOL haveExe = [fm fileExistsAtPath:exe], haveSC = [fm fileExistsAtPath:sc];
        FPLog(@"[%@] exe=%d SC_Info=%@", name, haveExe, [[fm contentsOfDirectoryAtPath:sc error:nil] componentsJoinedByString:@","]);
        if (!haveExe) continue;
        NSMutableArray *decryptedFrom = [NSMutableArray array];

        FPLog(@"-- J: binary + SC_Info inside own app bundle: %@", exe);
        if (fp_probe_file(exe.fileSystemRepresentation, modes3, 3, core_log, NULL) > 0) [decryptedFrom addObject:exe];

        NSString *base = [WorkDir() stringByAppendingPathComponent:[@"embedded-" stringByAppendingString:name]];
        [fm removeItemAtPath:base error:nil];
        NSMutableArray *variants = [NSMutableArray array];
        if (haveSC) {
            NSString *h = [base stringByAppendingPathComponent:@"H"];
            [fm createDirectoryAtPath:h withIntermediateDirectories:YES attributes:nil error:nil];
            [fm copyItemAtPath:exe toPath:[h stringByAppendingPathComponent:exeName] error:nil];
            symlink(sc.fileSystemRepresentation, [h stringByAppendingPathComponent:@"SC_Info"].fileSystemRepresentation);
            [variants addObject:@[@"H: container binary, SC_Info -> symlink to bundle SC_Info", h]];

            NSString *i = [base stringByAppendingPathComponent:@"I"];
            NSString *isc = [i stringByAppendingPathComponent:@"SC_Info"];
            [fm createDirectoryAtPath:isc withIntermediateDirectories:YES attributes:nil error:nil];
            [fm copyItemAtPath:exe toPath:[i stringByAppendingPathComponent:exeName] error:nil];
            for (NSString *f in [fm contentsOfDirectoryAtPath:sc error:nil])
                symlink([sc stringByAppendingPathComponent:f].fileSystemRepresentation, [isc stringByAppendingPathComponent:f].fileSystemRepresentation);
            [variants addObject:@[@"I: container binary, SC_Info/* -> per-file symlinks into bundle", i]];
        }
        NSString *ext = NSProcessInfo.processInfo.environment[@"FPD_SCLINK"];
        if (ext.length) {
            NSString *f = [base stringByAppendingPathComponent:@"F"];
            [fm createDirectoryAtPath:f withIntermediateDirectories:YES attributes:nil error:nil];
            [fm copyItemAtPath:exe toPath:[f stringByAppendingPathComponent:exeName] error:nil];
            symlink(ext.fileSystemRepresentation, [f stringByAppendingPathComponent:@"SC_Info"].fileSystemRepresentation);
            [variants addObject:@[[@"F: container binary, SC_Info -> symlink to " stringByAppendingString:ext], f]];
        }
        for (NSArray *v in variants) {
            NSString *bin = [v[1] stringByAppendingPathComponent:exeName];
            FPLog(@"-- %@: %@", v[0], bin);
            if (fp_probe_file(bin.fileSystemRepresentation, modes1, 1, core_log, NULL) > 0) [decryptedFrom addObject:bin];
        }
        if (decryptedFrom.count) {
            NSString *out = [outDir stringByAppendingPathComponent:[exeName stringByAppendingString:@".decrypted"]];
            int r = fp_decrypt_file([decryptedFrom.firstObject fileSystemRepresentation], out.fileSystemRepresentation, core_log, NULL);
            FPLog(@"=== %@: decrypted via %lu variant(s); wrote %@ (rc=%d) ===", name, (unsigned long)decryptedFrom.count, out, r);
        } else {
            FPLog(@"=== %@: no variant decrypted ===", name);
        }
    }
}

+ (void)copyTree:(NSString *)src to:(NSString *)dst skipped:(NSMutableArray *)skipped {
    NSFileManager *fm = NSFileManager.defaultManager;
    [fm createDirectoryAtPath:dst withIntermediateDirectories:YES attributes:nil error:nil];
    NSDirectoryEnumerator *en = [fm enumeratorAtPath:src];
    for (NSString *rel in en) {
        NSString *type = en.fileAttributes.fileType;
        NSString *s = [src stringByAppendingPathComponent:rel], *d = [dst stringByAppendingPathComponent:rel];
        if ([rel.lastPathComponent isEqualToString:@"SC_Info"]) { [en skipDescendants]; [skipped addObject:rel]; continue; }
        if ([type isEqualToString:NSFileTypeDirectory]) {
            [fm createDirectoryAtPath:d withIntermediateDirectories:YES attributes:nil error:nil];
        } else if ([type isEqualToString:NSFileTypeSymbolicLink]) {
            NSString *t = [fm destinationOfSymbolicLinkAtPath:s error:nil];
            if (!t || ![fm createSymbolicLinkAtPath:d withDestinationPath:t error:nil]) [skipped addObject:rel];
        } else if (![fm copyItemAtPath:s toPath:d error:nil]) {
            [skipped addObject:rel];
        }
    }
}

// Full export: EmbeddedPayload/<name>/ holds a complete copy of <name>.app (placed there by embed_ipa.sh).
// Every encrypted Mach-O is decrypted from its in-bundle path (where fairplayd can read it and its SC_Info),
// written into a container copy of the app, and the result is zipped into Documents/Decrypted/<name>-decrypted.ipa.
+ (void)embeddedExport {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSString *root = [self embeddedRoot];
    for (NSString *name in [fm contentsOfDirectoryAtPath:root error:nil]) @autoreleasepool {
        NSString *src = [root stringByAppendingPathComponent:name];
        NSDictionary *info = [NSDictionary dictionaryWithContentsOfFile:[src stringByAppendingPathComponent:@"Info.plist"]];
        if (!info) { FPLog(@"[%@] no Info.plist; not a full app copy, skipping export", name); continue; }
        FPLog(@"=== export %@ (%@ %@) ===", name, info[@"CFBundleIdentifier"], info[@"CFBundleShortVersionString"]);
        NSString *work = [WorkDir() stringByAppendingPathComponent:[@"export-" stringByAppendingString:name]];
        NSString *appDst = [[work stringByAppendingPathComponent:@"Payload"] stringByAppendingPathComponent:[name stringByAppendingPathExtension:@"app"]];
        [fm removeItemAtPath:work error:nil];
        // The app sandbox denies reading SC_Info contents even inside our own bundle (only fairplayd needs them),
        // and a decrypted IPA does not need them either: copy everything else, tolerating unreadable files.
        NSMutableArray *skipped = [NSMutableArray array];
        [self copyTree:src to:appDst skipped:skipped];
        FPLog(@"copied bundle; skipped %lu item(s): %@", (unsigned long)skipped.count, [skipped componentsJoinedByString:@", "]);
        int dec = 0, plain = 0, fail = 0;
        NSMutableArray *failed = [NSMutableArray array];
        for (NSString *rel in [self machOsUnder:src]) @autoreleasepool {
            int r = fp_decrypt_file([src stringByAppendingPathComponent:rel].fileSystemRepresentation,
                                    [appDst stringByAppendingPathComponent:rel].fileSystemRepresentation, core_log, NULL);
            if (r == 0) dec++; else if (r == 1) plain++; else { fail++; [failed addObject:rel]; }
            FPLog(@"  %@ %@", r == 0 ? @"[DECRYPTED]" : r == 1 ? @"[plain]    " : @"[FAILED]   ", rel);
        }
        NSString *outDir = [DocsDir() stringByAppendingPathComponent:@"Decrypted"];
        [fm createDirectoryAtPath:outDir withIntermediateDirectories:YES attributes:nil error:nil];
        NSString *ipa = [outDir stringByAppendingPathComponent:[NSString stringWithFormat:@"%@%@.ipa", name, fail ? @"-PARTIAL" : @"-decrypted"]];
        [fm removeItemAtPath:ipa error:nil];
        char zerr[512] = {0};
        int zr = zip_create_from_dir(work.fileSystemRepresentation, ipa.fileSystemRepresentation, zerr, sizeof zerr);
        [fm removeItemAtPath:work error:nil];
        FPLog(@"=== %@: %d decrypted, %d not encrypted, %d failed%@; %@ ===", name, dec, plain, fail,
              fail ? [NSString stringWithFormat:@" (%@)", [failed componentsJoinedByString:@", "]] : @"",
              zr == 0 ? [@"wrote " stringByAppendingString:ipa.lastPathComponent] : [NSString stringWithFormat:@"zip failed: %s", zerr]);
    }
}

+ (void)processAllDocumentsIPAs {
    NSFileManager *fm = NSFileManager.defaultManager;
    NSMutableArray *ipas = [NSMutableArray array];
    for (NSString *dir in @[DocsDir(), [DocsDir() stringByAppendingPathComponent:@"Inbox"]])
        for (NSString *f in [fm contentsOfDirectoryAtPath:dir error:nil])
            if ([f.pathExtension.lowercaseString isEqualToString:@"ipa"]) [ipas addObject:[dir stringByAppendingPathComponent:f]];
    if (!ipas.count) FPLog(@"no .ipa files in Documents/");
    for (NSString *p in ipas) @autoreleasepool { [self processIPA:p]; }
}

+ (void)runEnvironment {
    NSDictionary *env = NSProcessInfo.processInfo.environment;
    NSString *mode = env[@"FPD_AUTORUN"];
    NSFileManager *fm = NSFileManager.defaultManager;
    if (!mode) {
        // Launched from SpringBoard after installing a packed IPA: if a payload is embedded
        // and nothing has been exported yet, run the export automatically.
        NSString *root = [self embeddedRoot];
        BOOL hasPayload = NO;
        for (NSString *n in [fm contentsOfDirectoryAtPath:root error:nil]) {
            if ([fm fileExistsAtPath:[[root stringByAppendingPathComponent:n] stringByAppendingPathComponent:@"Info.plist"]]) {
                hasPayload = YES;
                break;
            }
        }
        if (!hasPayload) return;
        NSString *outDir = [DocsDir() stringByAppendingPathComponent:@"Decrypted"];
        if ([fm contentsOfDirectoryAtPath:outDir error:nil].count > 0) return;
        [self logEnvironment];
        FPLog(@"== auto-export: embedded payload found ==");
        [self embeddedExport];
        FPLog(@"== auto-export finished ==");
        return;
    }
    [self logEnvironment];
    if ([mode isEqualToString:@"installed"] || [mode isEqualToString:@"all"])
        [self probeInstalledAppsMatching:env[@"FPD_FILTER"] export:env[@"FPD_EXPORT"] != nil];
    if ([mode isEqualToString:@"embedded"] || [mode isEqualToString:@"all"])
        [self embeddedExperiment];
    if ([mode isEqualToString:@"export"])
        [self embeddedExport];
    if ([mode isEqualToString:@"ipa"] || [mode isEqualToString:@"all"])
        [self processAllDocumentsIPAs];
    FPLog(@"== autorun finished ==");
    if (env[@"FPD_EXIT"]) exit(0);
}

@end

#pragma mark - UI

@interface FPViewController : UIViewController <UIDocumentPickerDelegate>
@property (nonatomic, strong) UITextView *textView;
@property (nonatomic, strong) NSString *lastIPA;
@end

@implementation FPViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.systemBackgroundColor;
    UIStackView *buttons = [[UIStackView alloc] init];
    buttons.axis = UILayoutConstraintAxisHorizontal; buttons.distribution = UIStackViewDistributionFillEqually; buttons.spacing = 8;
    NSArray *titles = @[@"Pick IPA", @"Docs IPAs", @"Export", @"Share"];
    for (NSUInteger i = 0; i < titles.count; i++) {
        UIButton *b = [UIButton buttonWithConfiguration:UIButtonConfiguration.tintedButtonConfiguration primaryAction:nil];
        [b setTitle:titles[i] forState:UIControlStateNormal];
        b.tag = (NSInteger)i;
        [b addTarget:self action:@selector(tap:) forControlEvents:UIControlEventTouchUpInside];
        [buttons addArrangedSubview:b];
    }
    self.textView = [[UITextView alloc] init];
    self.textView.editable = NO;
    self.textView.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightRegular];
    UIStackView *root = [[UIStackView alloc] initWithArrangedSubviews:@[buttons, self.textView]];
    root.axis = UILayoutConstraintAxisVertical; root.spacing = 8;
    root.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:root];
    UILayoutGuide *g = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [root.leadingAnchor constraintEqualToAnchor:g.leadingAnchor constant:8],
        [root.trailingAnchor constraintEqualToAnchor:g.trailingAnchor constant:-8],
        [root.topAnchor constraintEqualToAnchor:g.topAnchor constant:8],
        [root.bottomAnchor constraintEqualToAnchor:g.bottomAnchor constant:-8],
    ]];
    __weak typeof(self) ws = self;
    gUILog = ^(NSString *s) {
        dispatch_async(dispatch_get_main_queue(), ^{
            UITextView *tv = ws.textView;
            tv.text = [tv.text stringByAppendingFormat:@"%@\n", s];
            [tv scrollRangeToVisible:NSMakeRange(tv.text.length, 0)];
        });
    };
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{ [FPRunner runEnvironment]; });
}

- (void)tap:(UIButton *)b {
    switch (b.tag) {
        case 0: {
            UTType *ipa = [UTType typeWithIdentifier:@"com.apple.itunes.ipa"];
            NSArray *types = ipa ? @[ipa, UTTypeZIP, UTTypeData] : @[UTTypeZIP, UTTypeData];
            UIDocumentPickerViewController *p = [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:types asCopy:YES];
            p.delegate = self;
            [self presentViewController:p animated:YES completion:nil];
            break;
        }
        case 1: [self background:^{ [FPRunner processAllDocumentsIPAs]; }]; break;
        case 2: [self background:^{ [FPRunner embeddedExport]; }]; break;
        case 3: {
            NSString *dir = [DocsDir() stringByAppendingPathComponent:@"Decrypted"];
            NSMutableArray *items = [NSMutableArray array];
            for (NSString *f in [NSFileManager.defaultManager contentsOfDirectoryAtPath:dir error:nil])
                [items addObject:[NSURL fileURLWithPath:[dir stringByAppendingPathComponent:f]]];
            [items addObject:[NSURL fileURLWithPath:[DocsDir() stringByAppendingPathComponent:@"fairplayed.log"]]];
            UIActivityViewController *av = [[UIActivityViewController alloc] initWithActivityItems:items applicationActivities:nil];
            av.popoverPresentationController.sourceView = b;
            [self presentViewController:av animated:YES completion:nil];
            break;
        }
    }
}

- (void)background:(dispatch_block_t)blk {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{ [FPRunner logEnvironment]; blk(); });
}

- (void)documentPicker:(UIDocumentPickerViewController *)c didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    NSURL *u = urls.firstObject; if (!u) return;
    NSString *dst = [DocsDir() stringByAppendingPathComponent:u.lastPathComponent];
    [NSFileManager.defaultManager removeItemAtPath:dst error:nil];
    [NSFileManager.defaultManager copyItemAtURL:u toURL:[NSURL fileURLWithPath:dst] error:nil];
    [self background:^{ [FPRunner processIPA:dst]; }];
}

@end

@interface SceneDelegate : UIResponder <UIWindowSceneDelegate>
@property (nonatomic, strong) UIWindow *window;
@end

@implementation SceneDelegate
- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session options:(UISceneConnectionOptions *)opts {
    self.window = [[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    self.window.rootViewController = [FPViewController new];
    [self.window makeKeyAndVisible];
}
@end

@interface AppDelegate : UIResponder <UIApplicationDelegate>
@end

@implementation AppDelegate
- (BOOL)application:(UIApplication *)app didFinishLaunchingWithOptions:(NSDictionary *)opts {
    NSString *logPath = [DocsDir() stringByAppendingPathComponent:@"fairplayed.log"];
    if (![NSFileManager.defaultManager fileExistsAtPath:logPath]) [NSData.data writeToFile:logPath atomically:NO];
    gLogFile = [NSFileHandle fileHandleForWritingAtPath:logPath];
    [gLogFile seekToEndOfFile];
    return YES;
}
@end

int main(int argc, char *argv[]) {
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, NSStringFromClass(AppDelegate.class));
    }
}
