#import <UIKit/UIKit.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>
#import <mach/mach.h>
#import <mach/mach_vm.h>
#import <sys/mman.h>
#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <cstdint>
#include <iomanip>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace {

struct BytePatternSpec {
    const char* name;
    const char* targetImageSubstr; // nullptr = quét mọi image
    const char* hexPattern;        // VD: "FF 03 01 D1 ? ? 01 A9"
};

// Khai báo pattern byte tùy chọn (có wildcard '?'). Chỉ khớp khi byte có thật trong bộ nhớ.
static const BytePatternSpec kScanPatterns[] = {
    // { "ExamplePrologue", "UnityFramework", "FF 03 01 D1 FD 7B 01 A9" },
};

struct ScannedOffsetEntry {
    std::string kind;        // "SEGMENT", "FUNC_START", "PATTERN_HIT"
    std::string imageName;
    std::string label;
    uint64_t runtimeAddr;
    uint64_t baseVmAddr;
    int64_t slide;
    int64_t offsetFromBase;
    bool verifiedSemanticGameOffset;
};

struct ParsedHexPattern {
    std::vector<uint8_t> bytes;
    std::vector<bool> mask; // true = bắt buộc khớp, false = wildcard '?'
};

static bool parseHexPattern(const char* hexStr, ParsedHexPattern& out) {
    out.bytes.clear();
    out.mask.clear();
    if (!hexStr) {
        return false;
    }

    std::istringstream iss(hexStr);
    std::string token;
    while (iss >> token) {
        if (token == "?" || token == "??") {
            out.bytes.push_back(0);
            out.mask.push_back(false);
        } else {
            if (token.size() != 2) {
                return false;
            }
            char* endPtr = nullptr;
            unsigned long val = std::strtoul(token.c_str(), &endPtr, 16);
            if (!endPtr || *endPtr != '\0' || val > 0xFF) {
                return false;
            }
            out.bytes.push_back(static_cast<uint8_t>(val));
            out.mask.push_back(true);
        }
    }
    return !out.bytes.empty();
}

static bool isReadableRange(uintptr_t addr, size_t len) {
    if (len == 0 || addr == 0) {
        return false;
    }
    if (addr > UINTPTR_MAX - len) {
        return false;
    }

    vm_size_t pageSize = 0;
    host_page_size(mach_task_self(), &pageSize);
    if (pageSize == 0) {
        pageSize = 4096;
    }

    uintptr_t startPage = addr & ~(static_cast<uintptr_t>(pageSize) - 1);
    uintptr_t endPage = (addr + len + pageSize - 1) & ~(static_cast<uintptr_t>(pageSize) - 1);

    vm_address_t regionAddr = static_cast<vm_address_t>(startPage);
    while (regionAddr < endPage) {
        vm_size_t regionSize = 0;
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t infoCount = VM_REGION_BASIC_INFO_COUNT_64;
        mach_vm_address_t queryAddr = regionAddr;
        kern_return_t kr = mach_vm_region(
            mach_task_self(),
            &queryAddr,
            &regionSize,
            VM_REGION_BASIC_INFO_64,
            reinterpret_cast<vm_region_info_t>(&info),
            &infoCount,
            nullptr
        );
        if (kr != KERN_SUCCESS || queryAddr > regionAddr || regionSize == 0) {
            return false;
        }
        if ((info.protection & VM_PROT_READ) == 0) {
            return false;
        }
        if (regionAddr + regionSize <= regionAddr) {
            break;
        }
        regionAddr += regionSize;
    }
    return true;
}

static std::string baseNameFromPath(const char* fullPath) {
    if (!fullPath) {
        return "<unknown>";
    }
    const char* slash = std::strrchr(fullPath, '/');
    return slash ? std::string(slash + 1) : std::string(fullPath);
}

static std::string hexU64(uint64_t v) {
    std::ostringstream oss;
    oss << "0x" << std::hex << std::uppercase << v;
    return oss.str();
}

static std::string hexI64(int64_t v) {
    std::ostringstream oss;
    if (v < 0) {
        oss << "-0x" << std::hex << std::uppercase << static_cast<uint64_t>(-v);
    } else {
        oss << "0x" << std::hex << std::uppercase << static_cast<uint64_t>(v);
    }
    return oss.str();
}

class OffsetScannerEngine {
public:
    void scanAll(std::string& outSummary) {
        entries_.clear();

        uint32_t imageCount = _dyld_image_count();
        size_t funcStartCount = 0;
        size_t segmentCount = 0;
        size_t patternHitCount = 0;

        std::vector<std::pair<std::string, ParsedHexPattern>> compiledPatterns;
        for (const auto& spec : kScanPatterns) {
            ParsedHexPattern p;
            if (parseHexPattern(spec.hexPattern, p)) {
                std::string target = spec.targetImageSubstr ? spec.targetImageSubstr : "";
                compiledPatterns.emplace_back(target, std::move(p));
            }
        }

        constexpr size_t kMaxFuncStartsPerImage = 4096;
        constexpr size_t kMaxPatternScanBytesPerSegment = 16 * 1024 * 1024;
        constexpr size_t kMaxPatternHitsTotal = 512;

        for (uint32_t i = 0; i < imageCount; ++i) {
            const char* rawName = _dyld_get_image_name(i);
            const mach_header_64* header = reinterpret_cast<const mach_header_64*>(_dyld_get_image_header(i));
            intptr_t slide = _dyld_get_image_vmaddr_slide(i);

            if (!header || header->magic != MH_MAGIC_64) {
                continue;
            }

            std::string shortName = baseNameFromPath(rawName);
            uint64_t baseVmAddr = 0;
            uint64_t textVmStart = 0;
            uint64_t textVmEnd = 0;
            uint32_t funcStartsOff = 0;
            uint32_t funcStartsSize = 0;
            uint32_t linkeditFileOff = 0;
            uint64_t linkeditVmAddr = 0;

            const uint8_t* cmdPtr = reinterpret_cast<const uint8_t*>(header + 1);
            for (uint32_t c = 0; c < header->ncmds; ++c) {
                const auto* lc = reinterpret_cast<const load_command*>(cmdPtr);
                if (!lc || lc->cmdsize < sizeof(load_command)) {
                    break;
                }
                uintptr_t lcEnd = reinterpret_cast<uintptr_t>(cmdPtr) + lc->cmdsize;
                if (!isReadableRange(reinterpret_cast<uintptr_t>(cmdPtr), lc->cmdsize)) {
                    break;
                }

                if (lc->cmd == LC_SEGMENT_64) {
                    const auto* seg = reinterpret_cast<const segment_command_64*>(lc);
                    uint64_t segStart = seg->vmaddr + static_cast<uint64_t>(slide);
                    uint64_t segEnd = segStart + seg->vmsize;

                    if (std::strcmp(seg->segname, SEG_TEXT) == 0) {
                        baseVmAddr = segStart;
                        textVmStart = segStart;
                        textVmEnd = segEnd;
                    } else if (std::strcmp(seg->segname, SEG_LINKEDIT) == 0) {
                        linkeditFileOff = seg->fileoff;
                        linkeditVmAddr = seg->vmaddr + static_cast<uint64_t>(slide);
                    }

                    entries_.push_back({
                        "SEGMENT",
                        shortName,
                        std::string(seg->segname),
                        segStart,
                        baseVmAddr != 0 ? baseVmAddr : segStart,
                        static_cast<int64_t>(slide),
                        static_cast<int64_t>(seg->vmaddr),
                        false
                    });
                    ++segmentCount;

                    size_t cappedSize = (std::min<size_t>)(static_cast<size_t>(seg->vmsize), kMaxPatternScanBytesPerSegment);
                    if (!compiledPatterns.empty() && cappedSize > 0 && isReadableRange(static_cast<uintptr_t>(segStart), cappedSize)) {
                        const uint8_t* mem = reinterpret_cast<const uint8_t*>(segStart);
                        for (const auto& patPair : compiledPatterns) {
                            if (!patPair.first.empty() && shortName.find(patPair.first) == std::string::npos) {
                                continue;
                            }
                            const auto& pat = patPair.second;
                            if (cappedSize < pat.bytes.size()) {
                                continue;
                            }
                            for (size_t off = 0; off + pat.bytes.size() <= cappedSize; ++off) {
                                if (patternHitCount >= kMaxPatternHitsTotal) {
                                    break;
                                }
                                bool matched = true;
                                for (size_t k = 0; k < pat.bytes.size(); ++k) {
                                    if (pat.mask[k] && mem[off + k] != pat.bytes[k]) {
                                        matched = false;
                                        break;
                                    }
                                }
                                if (matched) {
                                    uint64_t hitAddr = segStart + off;
                                    entries_.push_back({
                                        "PATTERN_HIT",
                                        shortName,
                                        std::string(seg->segname),
                                        hitAddr,
                                        baseVmAddr != 0 ? baseVmAddr : segStart,
                                        static_cast<int64_t>(slide),
                                        static_cast<int64_t>(hitAddr - (baseVmAddr != 0 ? baseVmAddr : segStart)),
                                        false
                                    });
                                    ++patternHitCount;
                                }
                            }
                        }
                    }
                } else if (lc->cmd == LC_FUNCTION_STARTS) {
                    const auto* fcmd = reinterpret_cast<const linkedit_data_command*>(lc);
                    funcStartsOff = fcmd->dataoff;
                    funcStartsSize = fcmd->datasize;
                }

                cmdPtr = reinterpret_cast<const uint8_t*>(lcEnd);
            }

            if (funcStartsOff > 0 && funcStartsSize > 0 && linkeditVmAddr > 0 && funcStartsOff >= linkeditFileOff) {
                uint64_t deltaFromLinkedit = static_cast<uint64_t>(funcStartsOff - linkeditFileOff);
                uintptr_t tablePtr = static_cast<uintptr_t>(linkeditVmAddr + deltaFromLinkedit);
                if (isReadableRange(tablePtr, funcStartsSize)) {
                    const uint8_t* p = reinterpret_cast<const uint8_t*>(tablePtr);
                    const uint8_t* end = p + funcStartsSize;
                    uint64_t curOffset = 0;
                    size_t parsedInImage = 0;

                    while (p < end && parsedInImage < kMaxFuncStartsPerImage) {
                        uint64_t delta = 0;
                        unsigned shift = 0;
                        bool ok = false;
                        while (p < end && shift < 64) {
                            uint8_t byte = *p++;
                            delta |= static_cast<uint64_t>(byte & 0x7F) << shift;
                            if ((byte & 0x80) == 0) {
                                ok = true;
                                break;
                            }
                            shift += 7;
                        }
                        if (!ok || delta == 0) {
                            break;
                        }
                        curOffset += delta;
                        uint64_t fnAddr = (baseVmAddr != 0 ? baseVmAddr : textVmStart) + curOffset;
                        if (textVmEnd == 0 || fnAddr < textVmEnd) {
                            entries_.push_back({
                                "FUNC_START",
                                shortName,
                                "fn_" + std::to_string(parsedInImage),
                                fnAddr,
                                baseVmAddr != 0 ? baseVmAddr : textVmStart,
                                static_cast<int64_t>(slide),
                                static_cast<int64_t>(curOffset),
                                false
                            });
                            ++funcStartCount;
                            ++parsedInImage;
                        }
                    }
                }
            }
        }

        std::ostringstream oss;
        oss << "Quet xong: " << imageCount << " images | "
            << segmentCount << " segments | "
            << funcStartCount << " func starts | "
            << patternHitCount << " pattern hits | Tong: "
            << entries_.size() << " ban ghi.";
        outSummary = oss.str();
    }

    bool exportToFile(std::string& outFilePath, std::string& outError) const {
        if (entries_.empty()) {
            outError = "Chua co du lieu quet. Hay bam 'Quet tat ca offset' truoc.";
            return false;
        }

        NSArray<NSString*>* paths = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES);
        NSString* docsDir = paths.firstObject;
        if (!docsDir) {
            outError = "Khong truy cap duoc thu muc Documents.";
            return false;
        }

        NSTimeInterval ts = [[NSDate date] timeIntervalSince1970];
        NSString* fileName = [NSString stringWithFormat:@"offsets_dump_%.0f.txt", ts];
        NSString* fullPath = [docsDir stringByAppendingPathComponent:fileName];

        std::ostringstream out;
        out << "# Offset Dump Report (Runtime Mach-O / Memory Scan)\n";
        out << "# Note: entries reflect measured binary/runtime locations, NOT verified semantic game offsets unless manually mapped.\n";
        out << "# Total entries: " << entries_.size() << "\n\n";

        for (size_t i = 0; i < entries_.size(); ++i) {
            const auto& e = entries_[i];
            out << "[" << i << "] "
                << "kind=" << e.kind
                << " | image=" << e.imageName
                << " | label=" << e.label
                << " | offset=" << hexI64(e.offsetFromBase)
                << " | base=" << hexU64(e.baseVmAddr)
                << " | slide=" << hexI64(e.slide)
                << " | runtime_va=" << hexU64(e.runtimeAddr)
                << " | semantic_verified=" << (e.verifiedSemanticGameOffset ? "true" : "false")
                << "\n";
        }

        NSString* contentStr = [NSString stringWithUTF8String:out.str().c_str()];
        if (!contentStr) {
            outError = "Loi ma hoa chuoi UTF-8 khi ghi file.";
            return false;
        }

        NSError* writeErr = nil;
        BOOL ok = [contentStr writeToFile:fullPath atomically:YES encoding:NSUTF8StringEncoding error:&writeErr];
        if (!ok) {
            outError = writeErr ? std::string(writeErr.localizedDescription.UTF8String) : "Ghi file that bai.";
            return false;
        }

        outFilePath = std::string(fullPath.UTF8String);
        return true;
    }

private:
    std::vector<ScannedOffsetEntry> entries_;
};

static OffsetScannerEngine gScanner;

} // namespace

@interface OffsetScannerOverlayController : NSObject
@property (nonatomic, strong) UIWindow* overlayWindow;
@property (nonatomic, strong) UIButton* toggleButton;
@property (nonatomic, strong) UIView* menuPanel;
@property (nonatomic, strong) UITextView* statusView;
@end

@implementation OffsetScannerOverlayController

+ (instancetype)sharedInstance {
    static OffsetScannerOverlayController* instance = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        instance = [[OffsetScannerOverlayController alloc] init];
    });
    return instance;
}

- (UIWindowScene*)activeWindowScene {
    for (UIScene* scene in [UIApplication sharedApplication].connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]]) {
            UIWindowScene* ws = (UIWindowScene*)scene;
            if (ws.activationState == UISceneActivationStateForegroundActive ||
                ws.activationState == UISceneActivationStateForegroundInactive) {
                return ws;
            }
        }
    }
    for (UIScene* scene in [UIApplication sharedApplication].connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]]) {
            return (UIWindowScene*)scene;
        }
    }
    return nil;
}

- (void)setupUI {
    if (self.overlayWindow) {
        return;
    }

    UIWindowScene* ws = [self activeWindowScene];
    CGRect bounds = ws ? ws.coordinateSpace.bounds : [UIScreen mainScreen].bounds;

    UIWindow* win = ws
        ? [[UIWindow alloc] initWithWindowScene:ws]
        : [[UIWindow alloc] initWithFrame:bounds];
    win.frame = bounds;
    win.windowLevel = UIWindowLevelAlert + 10;
    win.backgroundColor = [UIColor clearColor];
    win.userInteractionEnabled = YES;

    UIViewController* rootVC = [[UIViewController alloc] init];
    rootVC.view.backgroundColor = [UIColor clearColor];
    rootVC.view.userInteractionEnabled = YES;
    win.rootViewController = rootVC;

    UIButton* toggleBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    toggleBtn.frame = CGRectMake(20.0, 120.0, 56.0, 56.0);
    toggleBtn.backgroundColor = [UIColor colorWithRed:0.10 green:0.14 blue:0.22 alpha:0.95];
    [toggleBtn setTitle:@"MENU" forState:UIControlStateNormal];
    [toggleBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    toggleBtn.titleLabel.font = [UIFont boldSystemFontOfSize:12.0];
    toggleBtn.layer.cornerRadius = 8.0;
    toggleBtn.layer.borderWidth = 1.5;
    toggleBtn.layer.borderColor = [UIColor colorWithRed:0.25 green:0.75 blue:0.95 alpha:1.0].CGColor;
    [toggleBtn addTarget:self action:@selector(onToggleMenuTapped) forControlEvents:UIControlEventTouchUpInside];

    UIPanGestureRecognizer* panGesture = [[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onToggleButtonPanned:)];
    [toggleBtn addGestureRecognizer:panGesture];

    [rootVC.view addSubview:toggleBtn];
    self.toggleButton = toggleBtn;

    CGFloat panelWidth = MIN(340.0, bounds.size.width - 104.0);
    UIView* panel = [[UIView alloc] initWithFrame:CGRectMake(86.0, 110.0, panelWidth, 230.0)];
    panel.backgroundColor = [UIColor colorWithRed:0.08 green:0.10 blue:0.15 alpha:0.96];
    panel.layer.cornerRadius = 8.0;
    panel.layer.borderWidth = 1.5;
    panel.layer.borderColor = [UIColor colorWithRed:0.25 green:0.75 blue:0.95 alpha:1.0].CGColor;
    panel.hidden = NO;

    UILabel* titleLbl = [[UILabel alloc] initWithFrame:CGRectMake(10.0, 8.0, panelWidth - 20.0, 22.0)];
    titleLbl.text = @"OFFSET SCANNER & EXPORTER";
    titleLbl.textColor = [UIColor colorWithRed:0.45 green:0.88 blue:1.0 alpha:1.0];
    titleLbl.font = [UIFont boldSystemFontOfSize:13.0];
    [panel addSubview:titleLbl];

    UIButton* scanBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    scanBtn.frame = CGRectMake(10.0, 38.0, panelWidth - 20.0, 38.0);
    scanBtn.backgroundColor = [UIColor colorWithRed:0.14 green:0.45 blue:0.72 alpha:1.0];
    [scanBtn setTitle:@"Quét tất cả offset" forState:UIControlStateNormal];
    [scanBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    scanBtn.titleLabel.font = [UIFont boldSystemFontOfSize:13.0];
    scanBtn.layer.cornerRadius = 6.0;
    [scanBtn addTarget:self action:@selector(onScanOffsetsTapped) forControlEvents:UIControlEventTouchUpInside];
    [panel addSubview:scanBtn];

    UIButton* exportBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    exportBtn.frame = CGRectMake(10.0, 84.0, panelWidth - 20.0, 38.0);
    exportBtn.backgroundColor = [UIColor colorWithRed:0.12 green:0.56 blue:0.38 alpha:1.0];
    [exportBtn setTitle:@"Trích xuất file offset" forState:UIControlStateNormal];
    [exportBtn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    exportBtn.titleLabel.font = [UIFont boldSystemFontOfSize:13.0];
    exportBtn.layer.cornerRadius = 6.0;
    [exportBtn addTarget:self action:@selector(onExportOffsetsTapped) forControlEvents:UIControlEventTouchUpInside];
    [panel addSubview:exportBtn];

    UITextView* statusBox = [[UITextView alloc] initWithFrame:CGRectMake(10.0, 130.0, panelWidth - 20.0, 90.0)];
    statusBox.backgroundColor = [UIColor colorWithRed:0.05 green:0.06 blue:0.09 alpha:1.0];
    statusBox.textColor = [UIColor colorWithRed:0.85 green:0.92 blue:0.98 alpha:1.0];
    statusBox.font = [UIFont systemFontOfSize:11.0];
    statusBox.editable = NO;
    statusBox.text = @"Sẵn sàng. Bấm 'Quét tất cả offset' để quét Mach-O/bộ nhớ hiện tại.";
    statusBox.layer.cornerRadius = 4.0;
    [panel addSubview:statusBox];
    self.statusView = statusBox;

    [rootVC.view addSubview:panel];
    self.menuPanel = panel;

    [win makeKeyAndVisible];
    self.overlayWindow = win;
}

- (void)onToggleMenuTapped {
    self.menuPanel.hidden = !self.menuPanel.hidden;
}

- (void)onToggleButtonPanned:(UIPanGestureRecognizer*)gesture {
    UIView* target = gesture.view;
    if (!target || !target.superview) {
        return;
    }
    CGPoint translation = [gesture translationInView:target.superview];
    CGPoint center = target.center;
    center.x += translation.x;
    center.y += translation.y;

    CGFloat halfW = target.bounds.size.width * 0.5;
    CGFloat halfH = target.bounds.size.height * 0.5;
    CGSize parentSize = target.superview.bounds.size;

    center.x = MIN(MAX(center.x, halfW + 4.0), MAX(halfW + 4.0, parentSize.width - halfW - 4.0));
    center.y = MIN(MAX(center.y, halfH + 4.0), MAX(halfH + 4.0, parentSize.height - halfH - 4.0));

    target.center = center;
    [gesture setTranslation:CGPointZero inView:target.superview];
}

- (void)onScanOffsetsTapped {
    self.statusView.text = @"Đang quét Mach-O images và vùng nhớ hợp lệ...";
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        std::string summary;
        gScanner.scanAll(summary);
        NSString* nsSummary = [NSString stringWithUTF8String:summary.c_str()] ?: @"Hoàn tất quét.";
        dispatch_async(dispatch_get_main_queue(), ^{
            self.statusView.text = nsSummary;
        });
    });
}

- (void)onExportOffsetsTapped {
    std::string outPath;
    std::string errMsg;
    BOOL ok = gScanner.exportToFile(outPath, errMsg);
    dispatch_async(dispatch_get_main_queue(), ^{
        if (ok) {
            NSString* pathStr = [NSString stringWithUTF8String:outPath.c_str()] ?: @"";
            self.statusView.text = [NSString stringWithFormat:@"Đã trích xuất file thành công:\n%@", pathStr];
        } else {
            NSString* errStr = [NSString stringWithUTF8String:errMsg.c_str()] ?: @"Lỗi không xác định.";
            self.statusView.text = [NSString stringWithFormat:@"Lỗi trích xuất: %@", errStr];
        }
    });
}

@end

__attribute__((constructor))
static void OffsetScannerDylibEntry(void) {
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.0 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        [[OffsetScannerOverlayController sharedInstance] setupUI];
    });
}
