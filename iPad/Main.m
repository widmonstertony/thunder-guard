#import <UIKit/UIKit.h>
#import <sys/sysctl.h>
#import <sys/socket.h>
#import <net/if.h>
#import <net/if_var.h>
#import <time.h>
#include "Loopback.h"
#import "Direct/Check.h"
#include "GuardRelay.h"
#include "Rootless/Temporary.h"
#include <unistd.h>
#include "RouteMessages.h"
#ifndef RTM_IFINFO2
#define RTM_IFINFO2 0x12
#endif
static NSString *counterReadError;
#include "Counters.inc"

#include "Display.h"
static NSString *speed(double n) {
    if (n<1024) return [NSString stringWithFormat:@"%.0f B",n];
    if (n<1048576) return [NSString stringWithFormat:@"%.0f KB",n/1024];
    if (n<1073741824) return [NSString stringWithFormat:@"%.1f MB",n/1048576];
    return [NSString stringWithFormat:@"%.2f GB",n/1073741824];
}
static UILabel *label(NSString *s, CGFloat size, UIColor *color) {
    UILabel *l=[UILabel new]; l.text=s; l.textColor=color; l.numberOfLines=0;
    l.font=[UIFont systemFontOfSize:size weight:size>17?UIFontWeightSemibold:UIFontWeightRegular];
    return l;
}
static UIStackView *stack(NSArray *items, BOOL row, CGFloat gap) {
    UIStackView *s=[[UIStackView alloc]initWithArrangedSubviews:items];
    s.axis=row?UILayoutConstraintAxisHorizontal:UILayoutConstraintAxisVertical;
    s.spacing=gap;
    if(row) s.alignment=UIStackViewAlignmentCenter;
    return s;
}
static UIStackView *card(NSArray *items) {
    UIStackView *c=stack(items,NO,15); c.layoutMarginsRelativeArrangement=YES;
    c.layoutMargins=UIEdgeInsetsMake(20,20,20,20);
    c.layer.cornerRadius=20; c.layer.cornerCurve=kCACornerCurveContinuous;
    c.backgroundColor=UIColor.secondarySystemGroupedBackgroundColor;
    return c;
}

@interface Plot : UIView
@property(nonatomic,strong) NSMutableArray<NSValue *> *values;
@end
@implementation Plot
- (void)drawRect:(CGRect)rect {
    (void)rect;
    CGFloat width=self.bounds.size.width,h=self.bounds.size.height-4,peak=1024;
    for(NSValue *v in _values) peak=MAX(peak,MAX(v.CGPointValue.x,v.CGPointValue.y));
    UIBezierPath *grid=[UIBezierPath bezierPath];
    for(int i=0;i<5;i++) {
        [grid moveToPoint:CGPointMake(0,2+h*i/4)];
        [grid addLineToPoint:CGPointMake(width,2+h*i/4)];
    }
    [UIColor.separatorColor setStroke]; grid.lineWidth=0.5; [grid stroke];
    for(int i=0;i<2;i++) {
        UIBezierPath *line=[UIBezierPath bezierPath]; line.lineWidth=2; line.lineJoinStyle=kCGLineJoinRound;
        for(NSUInteger j=0;j<_values.count;j++){
            CGPoint v=_values[j].CGPointValue;
            CGPoint p=CGPointMake(width*(60-_values.count+j)/59,2+h*(1-(i?v.y:v.x)/peak));
            if(!j)[line moveToPoint:p]; else [line addLineToPoint:p];
        }
        [(i?UIColor.systemOrangeColor:UIColor.systemBlueColor) setStroke]; [line stroke];
    }
}
@end

#ifdef PG_SYSTEM
#import "SystemFilter/DashboardBridge.h"
#import "GuardSystem-Swift.h"
NSArray<NSNumber *> *PGInterfaceBytes(void) {
    uint64_t a,b;
    if(!counters(&a,&b))return @[];
    return @[@(a),@(b)];
}
#else
#include "RelayPanel.inc"
#include "Rootless/ServicePanel.inc"
#include "Rootless/ClientList.inc"
int PGTestOwner(void);
int runServiceClient(void);
#endif
@interface Panel : UIViewController
@end
@implementation Panel {
#ifndef PG_SYSTEM
    RelayPanel *relayPanel;
    ServicePanel *servicePanel;
    ClientList *clients;
#endif
    Plot *plot;
    UILabel *down,*up,*totals,*status,*result;
    UIButton *test;
    UISwitch *toggle;
    NSTimer *timer;
    uint64_t rx,tx,allrx,alltx;
    double last;
    int tick;
    BOOL pending, desired, rejected;
    double started;
}
- (void)viewDidLoad {
    [super viewDidLoad];
    self.title=@"TonTon P2PGuard"; self.view.backgroundColor=UIColor.systemGroupedBackgroundColor;
    UIColor *muted=UIColor.secondaryLabelColor,*ink=UIColor.labelColor;
    UIScrollView *scroll=[UIScrollView new]; scroll.translatesAutoresizingMaskIntoConstraints=NO;
    [self.view addSubview:scroll];
    down=label(@"—",26,ink); up=label(@"—",26,ink);
    for(UILabel *l in @[down,up]){
        l.font=[UIFont monospacedDigitSystemFontOfSize:26 weight:UIFontWeightSemibold];
        l.adjustsFontSizeToFitWidth=YES; l.minimumScaleFactor=.5; l.numberOfLines=1;
    }
    UIStackView *rates=stack(@[stack(@[label(@"↓ 下载",16,UIColor.systemBlueColor),down],NO,6),
                                stack(@[label(@"↑ 上传",16,UIColor.systemOrangeColor),up],NO,6)],YES,10);
    rates.distribution=UIStackViewDistributionFillEqually;
    plot=[Plot new]; plot.values=[NSMutableArray array]; plot.backgroundColor=UIColor.clearColor;
    totals=label(@"正在读取无线局域网和蜂窝网络流量…",14,muted);
    status=label(@"正在检查状态栏…",14,muted);
    toggle=[UISwitch new]; toggle.enabled=NO; toggle.accessibilityLabel=@"状态栏网速";
    [toggle addTarget:self action:@selector(change) forControlEvents:UIControlEventValueChanged];
    result=label(@"比较仅选其他标识、选中本 App、撤销规则三种直连结果。测试不会改变已保存的规则。",15,muted);
    test=[UIButton buttonWithConfiguration:UIButtonConfiguration.tintedButtonConfiguration primaryAction:nil];
    [test setTitle:@"运行 BT 收发自测" forState:UIControlStateNormal];
    [test addTarget:self action:@selector(check) forControlEvents:UIControlEventTouchUpInside];
#ifdef PG_SYSTEM
    self.title=@"网络与自测";
    UIStackView *body=stack(@[
#else
    BOOL installed=[NSFileManager.defaultManager fileExistsAtPath:@"/var/jb/usr/libexec/tonton-guard"];
    if(installed)servicePanel=[ServicePanel new];else relayPanel=[RelayPanel new];
    clients=[ClientList new];
    UIStackView *body=stack(@[installed?servicePanel.view:relayPanel.view,clients.view,
#endif
        card(@[rates,plot,label(@"最近 60 秒  ·  整机网速",14,muted),totals]),
        card(@[stack(@[label(@"状态栏网速",19,ink),toggle],YES,10),status]),
        card(@[label(@"P2P 过滤自测",19,ink),result,test]),
        label(@"网速包括所有 App，不能用来判断 P2P。自测数据不计入拦截记录。",14,muted)],NO,16);
    body.translatesAutoresizingMaskIntoConstraints=NO; [scroll addSubview:body];
    NSLayoutConstraint *fill=[body.widthAnchor constraintEqualToAnchor:scroll.frameLayoutGuide.widthAnchor constant:-32];
    fill.priority=750;
    [NSLayoutConstraint activateConstraints:@[
        [scroll.leadingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.leadingAnchor],
        [scroll.trailingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.trailingAnchor],
        [scroll.topAnchor constraintEqualToAnchor:self.view.topAnchor],
        [scroll.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
        [body.centerXAnchor constraintEqualToAnchor:scroll.frameLayoutGuide.centerXAnchor],
        [body.topAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.topAnchor constant:8],
        [body.bottomAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.bottomAnchor constant:-32],
        [body.widthAnchor constraintLessThanOrEqualToAnchor:scroll.frameLayoutGuide.widthAnchor constant:-32],
        [body.widthAnchor constraintLessThanOrEqualToConstant:680],fill,
        [scroll.contentLayoutGuide.widthAnchor constraintEqualToAnchor:scroll.frameLayoutGuide.widthAnchor],
        [plot.heightAnchor constraintEqualToConstant:138]]];
    [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(refresh:) name:UIApplicationDidBecomeActiveNotification object:nil];
    [NSNotificationCenter.defaultCenter addObserver:self selector:@selector(stop:) name:UIApplicationWillResignActiveNotification object:nil];
    [self refresh:nil];
}
- (void)stop:(NSNotification *)n {
    (void)n; [timer invalidate]; timer=nil; last=0; [plot.values removeAllObjects]; [plot setNeedsDisplay];
}
- (void)refresh:(NSNotification *)n {
    [self stop:n]; tick=0; [self sample];
    timer=[NSTimer scheduledTimerWithTimeInterval:1 target:self selector:@selector(sample) userInfo:nil repeats:YES];
}
- (void)plugin {
    NSDictionary *info=[NSDictionary dictionaryWithContentsOfURL:[NSURL fileURLWithPath:statePath] error:nil];
    NSDate *stamp=[NSFileManager.defaultManager attributesOfItemAtPath:statePath error:nil].fileModificationDate;
    BOOL live=info[@"enabled"] && stamp && fabs(stamp.timeIntervalSinceNow)<16;
    if(pending) {
        BOOL updated=live && [info[@"updated_at"] doubleValue]>started && [info[@"enabled"] boolValue]==desired;
        if(!updated && NSDate.date.timeIntervalSince1970-started<12)return;
        pending=NO; rejected=!updated;
        if(!updated) updateDisplay(!desired);
    }
    BOOL compatible=live && [info[@"guard_display_v1"] boolValue];
    toggle.hidden=!compatible; toggle.enabled=compatible;
    if(!live){status.text=@"无法确认插件状态。可在系统设置的「右上角实时网速」中切换。";return;}
    toggle.on=[info[@"enabled"] boolValue];
    if(!compatible) {
        NSString *where=[info[@"enabled"] boolValue] && [info[@"event"] isEqual:@"sampling"] ? @"正在采样" : @"未在采样";
        status.text=[NSString stringWithFormat:@"Tony Native Network Speed  ·  %@\n可在系统设置的「右上角实时网速」中切换。",where];
        return;
    }
    if(rejected) status.text=@"插件未确认更改。请使用系统设置中的「右上角实时网速」。";
    else if(!toggle.on)status.text=@"已关闭状态栏显示。";
    else if([info[@"live_label_count"] intValue]!=1 || ![info[@"event"] isEqual:@"sampling"])
        status.text=@"已开启，等待状态栏和采样器就绪。";
    else status.text=@"Tony Native Network Speed 已连接  ·  右上角显示中";
}
- (void)change {
    desired=toggle.on;
    started=NSDate.date.timeIntervalSince1970;
    if(!updateDisplay(desired)){updateDisplay(!desired); rejected=YES; [self plugin]; return;}
    pending=YES; rejected=NO; toggle.enabled=NO; status.text=@"正在核对插件回报…";
}
- (void)sample {
    if(pending || tick++%5==0)[self plugin];
    uint64_t a,b; double now=monotonicTime();
    if(!counters(&a,&b) || now<=0){
        last=0; down.text=up.text=@"—"; totals.text=@"暂时无法读取接口计数"; [plot.values removeAllObjects]; [plot setNeedsDisplay]; return;
    }
    if(last && now>last && now-last<3 && a>=rx && b>=tx){
        double d=(a-rx)/(now-last),u=(b-tx)/(now-last);
        allrx+=a-rx; alltx+=b-tx;
        down.text=[speed(d) stringByAppendingString:@"/s"]; up.text=[speed(u) stringByAppendingString:@"/s"];
        [plot.values addObject:[NSValue valueWithCGPoint:CGPointMake(d,u)]];
        if(plot.values.count>60)[plot.values removeObjectAtIndex:0]; [plot setNeedsDisplay];
        totals.text=[NSString stringWithFormat:@"前台累计    ↓ %@     ↑ %@",speed(allrx),speed(alltx)];
    } else {down.text=up.text=@"—"; [plot.values removeAllObjects]; [plot setNeedsDisplay];}
    rx=a; tx=b; last=now;
}
- (void)check {
    test.enabled=NO; result.text=@"正在比较放行和拦截两组本机样本…";
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
        PGChecks c=PGRunChecks();
        NSDictionary *route=PGCheckDirect();
        dispatch_async(dispatch_get_main_queue(),^{
            self->test.enabled=YES;
            self->result.text=[NSString stringWithFormat:@"本机回环  ·  仅限自测\n放行对照 %@    元数据 %@\n↑ 文件上传 %@    ↓ 文件下载 %@\n本 App 直连规则 %@ · 不代表其他 App 已接入。",c.control?@"通过":@"失败",c.metadata?@"通过":@"失败",c.upload?@"已拦":@"未验证",c.download?@"已拦":@"未验证",[route[@"ok"] boolValue]?@"通过":@"未通过"];
        });
    });
}
@end
#ifdef PG_SYSTEM
UIViewController *PGToolsPanel(void){return [Panel new];}
@interface PGSceneDelegate : UIResponder<UIWindowSceneDelegate>
@property(nonatomic,strong) UIWindow *window;
@end
@implementation PGSceneDelegate
- (void)scene:(UIScene *)scene willConnectToSession:(UISceneSession *)session options:(UISceneConnectionOptions *)options {
    if (![scene isKindOfClass:UIWindowScene.class]) return;
    self.window=[[UIWindow alloc] initWithWindowScene:(UIWindowScene *)scene];
    self.window.rootViewController=[PGRootFactory controller];
    [self.window makeKeyAndVisible];
}
@end
#endif
@interface Delegate : UIResponder<UIApplicationDelegate>
@property(nonatomic,strong) UIWindow *window;
@end
@implementation Delegate
- (BOOL)application:(UIApplication *)app didFinishLaunchingWithOptions:(NSDictionary *)opts {
    (void)app;(void)opts;
#ifdef PG_SYSTEM
    return YES;
#else
    self.window=[[UIWindow alloc]initWithFrame:UIScreen.mainScreen.bounds];
    UINavigationController *nav=[[UINavigationController alloc]initWithRootViewController:[Panel new]];
    nav.navigationBar.prefersLargeTitles=YES; self.window.rootViewController=nav; [self.window makeKeyAndVisible]; return YES;
#endif
}
@end
int main(int argc,char **argv) {
    @autoreleasepool {
        if(argc==2 && !strcmp(argv[1],"--direct-check")){
            NSDictionary *r=PGCheckDirect();
            NSData *json=[NSJSONSerialization dataWithJSONObject:r options:0 error:nil];
            fwrite(json.bytes,1,json.length,stdout);puts("");
            return [r[@"ok"] boolValue]?0:1;
        }
#ifndef PG_SYSTEM
        if(argc==2 && !strcmp(argv[1],"--test-owner"))return PGTestOwner();
        if(argc==2 && !strcmp(argv[1],"--client"))return runServiceClient();
        if(argc==2 && !strcmp(argv[1],"--trial-service"))return PGTrialService();
#endif
        if(argc==2 && !strcmp(argv[1],"--verify-display"))return checkDisplay();
        if(argc==2 && !strcmp(argv[1],"--self-test")){
            PGChecks c=PGRunChecks(); uint64_t a,b; BOOL ok=counters(&a,&b);
            printf("control=%d metadata=%d upload=%d download=%d counters=%d\n",c.control,c.metadata,c.upload,c.download,ok);
            return !(c.control&&c.metadata&&c.upload&&c.download&&ok);
        }
        return UIApplicationMain(argc,argv,nil,NSStringFromClass(Delegate.class));
    }
}
