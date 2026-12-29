#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>

#include "tray_abi.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <spawn.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

extern char **environ;

static pthread_mutex_t g_queue_mu = PTHREAD_MUTEX_INITIALIZER;
static int32_t g_events[64];
static size_t g_event_head = 0;
static size_t g_event_tail = 0;
static int g_wake_pipe[2] = {-1, -1};
static _Atomic int32_t g_state_dirty = 0;

static void wake_ui(void) {
    int wfd = g_wake_pipe[1];
    if (wfd >= 0) {
        uint8_t b = 1;
        ssize_t unused = write(wfd, &b, 1);
        (void)unused;
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        if (NSApp != nil) {
            NSEvent *ev = [NSEvent otherEventWithType:NSEventTypeApplicationDefined
                                             location:NSZeroPoint
                                        modifierFlags:0
                                            timestamp:0
                                         windowNumber:0
                                              context:nil
                                              subtype:0
                                                data1:0
                                                data2:0];
            if (ev != nil) {
                [NSApp postEvent:ev atStart:NO];
            }
        }
    });
}

static void push_event(int32_t ev) {
    pthread_mutex_lock(&g_queue_mu);
    size_t next = (g_event_tail + 1) % 64;
    if (next != g_event_head) {
        g_events[g_event_tail] = ev;
        g_event_tail = next;
    }
    pthread_mutex_unlock(&g_queue_mu);
    wake_ui();
}

static void ensure_wake_pipe(void) {
    if (g_wake_pipe[0] >= 0) {
        return;
    }
    if (pipe(g_wake_pipe) == 0) {
        for (int i = 0; i < 2; i++) {
            int flags = fcntl(g_wake_pipe[i], F_GETFL, 0);
            if (flags >= 0) {
                fcntl(g_wake_pipe[i], F_SETFL, flags | O_NONBLOCK);
            }
            int fdflags = fcntl(g_wake_pipe[i], F_GETFD, 0);
            if (fdflags >= 0) {
                fcntl(g_wake_pipe[i], F_SETFD, fdflags | FD_CLOEXEC);
            }
        }
    }
}

@interface SecretdTrayTarget : NSObject
@property (nonatomic, strong) NSMenu *menu;
@property (nonatomic, strong) NSStatusItem *item;
- (void)onButtonClick:(id)sender;
- (void)onShow:(id)sender;
- (void)onLock:(id)sender;
- (void)onQuit:(id)sender;
@end

@implementation SecretdTrayTarget

- (void)onButtonClick:(id)sender {
    (void)sender;
    NSEvent *event = [NSApp currentEvent];
    if (event != nil &&
        (event.type == NSEventTypeRightMouseUp ||
         event.type == NSEventTypeRightMouseDown ||
         (event.modifierFlags & NSEventModifierFlagControl) != 0)) {
        if (self.item != nil && self.menu != nil) {
            self.item.menu = self.menu;
            [self.item.button performClick:nil];
            self.item.menu = nil;
        }
        return;
    }
    push_event(2); // Toggle
}

- (void)onShow:(id)sender {
    (void)sender;
    push_event(1); // Show
}

- (void)onLock:(id)sender {
    (void)sender;
    push_event(3); // Lock
}

- (void)onQuit:(id)sender {
    (void)sender;
    push_event(4); // Quit
}

@end

static SecretdTrayTarget *g_target = nil;

static BOOL has_visible_app_window(void) {
    if (NSApp == nil) {
        return NO;
    }
    Class statusWinClass = NSClassFromString(@"NSStatusBarWindow");
    for (NSWindow *w in [NSApp windows]) {
        if (w != nil && [w isVisible] && (statusWinClass == Nil || ![w isKindOfClass:statusWinClass])) {
            return YES;
        }
    }
    return NO;
}

static BOOL is_system_quit_event(NSAppleEventDescriptor *event) {
    if (event == nil) {
        return NO;
    }
    NSAppleEventDescriptor *reasonDesc = [event attributeDescriptorForKeyword:(AEKeyword)0x7768793fu];
    if (reasonDesc == nil) {
        return NO;
    }
    uint32_t reason = (uint32_t)[reasonDesc enumCodeValue];
    return reason == 0x6c6f676fu || // logo
           reason == 0x726c676fu || // rlgo
           reason == 0x73687574u || // shut
           reason == 0x72657374u || // rest
           reason == 0x73687273u || // shrs
           reason == 0x73687364u;   // shsd
}

@protocol SecretdQuitEventHandler <NSObject>
- (void)handleQuitAppleEvent:(NSAppleEventDescriptor *)event withReplyEvent:(NSAppleEventDescriptor *)replyEvent;
@end

@interface SecretdAppDelegateProxy : NSObject <NSApplicationDelegate, SecretdQuitEventHandler>
@property (nonatomic, strong) id<NSApplicationDelegate> inner;
@end

@implementation SecretdAppDelegateProxy

- (NSApplicationTerminateReply)applicationShouldTerminate:(NSApplication *)sender {
    if (has_visible_app_window() && self.inner != nil &&
        [self.inner respondsToSelector:@selector(applicationShouldTerminate:)]) {
        (void)[self.inner applicationShouldTerminate:sender];
    }
    return NSTerminateCancel;
}

- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)sender {
    (void)sender;
    return NO;
}

- (BOOL)applicationShouldHandleReopen:(NSApplication *)sender hasVisibleWindows:(BOOL)flag {
    if (!flag) {
        push_event(1); // Show
        return YES;
    }
    if (self.inner != nil &&
        [self.inner respondsToSelector:@selector(applicationShouldHandleReopen:hasVisibleWindows:)]) {
        return [self.inner applicationShouldHandleReopen:sender hasVisibleWindows:flag];
    }
    return YES;
}

- (void)handleQuitAppleEvent:(NSAppleEventDescriptor *)event withReplyEvent:(NSAppleEventDescriptor *)replyEvent {
    if (is_system_quit_event(event)) {
        push_event(4); // Quit
        return;
    }
    if (has_visible_app_window() && self.inner != nil &&
        [self.inner respondsToSelector:@selector(handleQuitAppleEvent:withReplyEvent:)]) {
        [(id<SecretdQuitEventHandler>)self.inner handleQuitAppleEvent:event withReplyEvent:replyEvent];
    }
}

- (BOOL)respondsToSelector:(SEL)aSelector {
    if ([super respondsToSelector:aSelector]) {
        return YES;
    }
    return self.inner != nil && [self.inner respondsToSelector:aSelector];
}

- (id)forwardingTargetForSelector:(SEL)aSelector {
    if (self.inner != nil && [self.inner respondsToSelector:aSelector]) {
        return self.inner;
    }
    return [super forwardingTargetForSelector:aSelector];
}

@end

static SecretdAppDelegateProxy *g_delegate_proxy = nil;

static NSImage *make_image_from_rgba(const uint8_t *rgba, size_t rgba_len, uint32_t width, uint32_t height) {
    if (rgba == NULL || width == 0 || height == 0) {
        return nil;
    }
    size_t expected = (size_t)width * (size_t)height * 4u;
    if (rgba_len < expected) {
        return nil;
    }
    NSBitmapImageRep *rep = [[NSBitmapImageRep alloc]
        initWithBitmapDataPlanes:NULL
                      pixelsWide:(NSInteger)width
                      pixelsHigh:(NSInteger)height
                   bitsPerSample:8
                 samplesPerPixel:4
                        hasAlpha:YES
                        isPlanar:NO
                  colorSpaceName:NSCalibratedRGBColorSpace
                    bitmapFormat:0
                     bytesPerRow:(NSInteger)(width * 4u)
                    bitsPerPixel:32];
    if (rep == nil) {
        return nil;
    }
    memcpy(rep.bitmapData, rgba, expected);
    NSImage *image = [[NSImage alloc] initWithSize:NSMakeSize((CGFloat)width / 2.0, (CGFloat)height / 2.0)];
    [image addRepresentation:rep];
    return image;
}

static void populate_menu(NSMenu *menu, SecretdTrayTarget *target, uint8_t unlocked, uint32_t pending_count) {
    [menu removeAllItems];
    if (pending_count > 0) {
        NSString *title = (pending_count == 1)
            ? @"1 access request pending"
            : [NSString stringWithFormat:@"%u access requests pending", pending_count];
        NSMenuItem *pendingItem = [[NSMenuItem alloc] initWithTitle:title action:nil keyEquivalent:@""];
        pendingItem.enabled = NO;
        [menu addItem:pendingItem];
        [menu addItem:[NSMenuItem separatorItem]];
    }
    NSMenuItem *showItem = [[NSMenuItem alloc] initWithTitle:@"Open secretd" action:@selector(onShow:) keyEquivalent:@""];
    showItem.target = target;
    showItem.enabled = YES;
    [menu addItem:showItem];

    NSMenuItem *lockItem = [[NSMenuItem alloc] initWithTitle:@"Lock vault" action:@selector(onLock:) keyEquivalent:@""];
    lockItem.target = target;
    lockItem.enabled = (unlocked != 0);
    [menu addItem:lockItem];

    [menu addItem:[NSMenuItem separatorItem]];

    NSMenuItem *quitItem = [[NSMenuItem alloc] initWithTitle:@"Quit secretd" action:@selector(onQuit:) keyEquivalent:@""];
    quitItem.target = target;
    quitItem.enabled = YES;
    [menu addItem:quitItem];
}

void secretd_configure_accessory_app(void) {
    @autoreleasepool {
        NSApplication *app = [NSApplication sharedApplication];
        if (g_delegate_proxy == nil) {
            g_delegate_proxy = [[SecretdAppDelegateProxy alloc] init];
        }
        id<NSApplicationDelegate> currentDelegate = [app delegate];
        if (currentDelegate != g_delegate_proxy) {
            g_delegate_proxy.inner = currentDelegate;
            [app setDelegate:g_delegate_proxy];
        }
        [[NSAppleEventManager sharedAppleEventManager]
            setEventHandler:g_delegate_proxy
                andSelector:@selector(handleQuitAppleEvent:withReplyEvent:)
              forEventClass:(AEEventClass)0x61657674u
                 andEventID:(AEEventID)0x71756974u];
        if ([app activationPolicy] != NSApplicationActivationPolicyAccessory) {
            BOOL wasActive = [app isActive];
            NSWindow *keyWin = [app keyWindow];
            [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
            if (wasActive || (keyWin != nil && [keyWin isVisible])) {
                [app activateIgnoringOtherApps:YES];
                if (keyWin != nil && [keyWin isVisible]) {
                    [keyWin makeKeyAndOrderFront:nil];
                }
            }
        }
    }
}

int32_t secretd_tray_init(const uint8_t *rgba, size_t rgba_len, uint32_t width, uint32_t height, uint8_t unlocked, uint32_t pending_count) {
    ensure_wake_pipe();
    @autoreleasepool {
        if (g_target != nil) {
            return 0;
        }
        SecretdTrayTarget *target = [[SecretdTrayTarget alloc] init];
        NSMenu *menu = [[NSMenu alloc] initWithTitle:@"secretd"];
        menu.autoenablesItems = NO;
        populate_menu(menu, target, unlocked, pending_count);

        NSStatusItem *item = [[NSStatusBar systemStatusBar] statusItemWithLength:NSSquareStatusItemLength];
        if (item == nil) {
            return -1;
        }
        target.menu = menu;
        target.item = item;

        NSStatusBarButton *button = item.button;
        if (button != nil) {
            NSImage *img = make_image_from_rgba(rgba, rgba_len, width, height);
            if (img != nil) {
                button.image = img;
            }
            button.toolTip = @"secretd";
            button.target = target;
            button.action = @selector(onButtonClick:);
            [button sendActionOn:(NSEventMaskLeftMouseUp | NSEventMaskRightMouseUp)];
        }
        g_target = target;
    }
    return 0;
}

void secretd_tray_set_icon(const uint8_t *rgba, size_t rgba_len, uint32_t width, uint32_t height) {
    @autoreleasepool {
        if (g_target == nil || g_target.item == nil || g_target.item.button == nil) {
            return;
        }
        NSImage *img = make_image_from_rgba(rgba, rgba_len, width, height);
        if (img != nil) {
            g_target.item.button.image = img;
        }
    }
}

void secretd_tray_set_tooltip(const char *tooltip) {
    if (tooltip == NULL) {
        return;
    }
    @autoreleasepool {
        if (g_target == nil || g_target.item == nil || g_target.item.button == nil) {
            return;
        }
        NSString *str = [NSString stringWithUTF8String:tooltip];
        if (str != nil) {
            g_target.item.button.toolTip = str;
        }
    }
}

void secretd_tray_rebuild_menu(uint8_t unlocked, uint32_t pending_count) {
    @autoreleasepool {
        if (g_target == nil || g_target.menu == nil) {
            return;
        }
        populate_menu(g_target.menu, g_target, unlocked, pending_count);
    }
}

int32_t secretd_tray_wake_fd(void) {
    ensure_wake_pipe();
    return g_wake_pipe[0];
}

int32_t secretd_tray_poll_event(void) {
    int rfd = g_wake_pipe[0];
    if (rfd >= 0) {
        uint8_t buf[64];
        while (read(rfd, buf, sizeof(buf)) > 0) {
        }
    }
    int32_t ev = 0;
    pthread_mutex_lock(&g_queue_mu);
    if (g_event_head != g_event_tail) {
        ev = g_events[g_event_head];
        g_event_head = (g_event_head + 1) % 64;
    }
    pthread_mutex_unlock(&g_queue_mu);
    return ev;
}

void secretd_tray_notify_state(void) {
    atomic_store(&g_state_dirty, 1);
    ensure_wake_pipe();
    wake_ui();
}

int32_t secretd_tray_take_state_dirty(void) {
    return atomic_exchange(&g_state_dirty, 0);
}

void secretd_tray_shutdown(void) {
    @autoreleasepool {
        if (g_delegate_proxy != nil) {
            if (NSApp != nil && [NSApp delegate] == g_delegate_proxy) {
                [NSApp setDelegate:g_delegate_proxy.inner];
            }
            g_delegate_proxy.inner = nil;
            g_delegate_proxy = nil;
        }
        if (g_target != nil) {
            if (g_target.item != nil) {
                [[NSStatusBar systemStatusBar] removeStatusItem:g_target.item];
            }
            g_target = nil;
        }
    }
    if (g_wake_pipe[0] >= 0) {
        close(g_wake_pipe[0]);
        g_wake_pipe[0] = -1;
    }
    if (g_wake_pipe[1] >= 0) {
        close(g_wake_pipe[1]);
        g_wake_pipe[1] = -1;
    }
}

int32_t secretd_pipe_open(int32_t *read_fd, int32_t *write_fd) {
    if (read_fd == NULL || write_fd == NULL) {
        return -1;
    }
    int fds[2] = {-1, -1};
    if (pipe(fds) != 0) {
        return -1;
    }
    for (int i = 0; i < 2; i++) {
        int flags = fcntl(fds[i], F_GETFL, 0);
        if (flags >= 0) {
            fcntl(fds[i], F_SETFL, flags | O_NONBLOCK);
        }
        int fdflags = fcntl(fds[i], F_GETFD, 0);
        if (fdflags >= 0) {
            fcntl(fds[i], F_SETFD, fdflags | FD_CLOEXEC);
        }
    }
    *read_fd = fds[0];
    *write_fd = fds[1];
    return 0;
}

void secretd_pipe_wake(int32_t write_fd) {
    if (write_fd >= 0) {
        uint8_t b = 1;
        ssize_t unused = write(write_fd, &b, 1);
        (void)unused;
    }
}

void secretd_pipe_close(int32_t fd) {
    if (fd >= 0) {
        close(fd);
    }
}

int32_t secretd_wait_readable(int32_t fd, int32_t wake_fd, int32_t timeout_ms) {
    if (fd < 0) {
        return -1;
    }
    struct pollfd pfds[2];
    nfds_t nfds = 1;
    pfds[0].fd = fd;
    pfds[0].events = POLLIN;
    pfds[0].revents = 0;
    if (wake_fd >= 0) {
        pfds[1].fd = wake_fd;
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;
        nfds = 2;
    }
    int rc = poll(pfds, nfds, timeout_ms);
    if (rc < 0) {
        return (errno == EINTR) ? 0 : -1;
    }
    if (rc == 0) {
        return 0;
    }
    if (pfds[0].revents & (POLLIN | POLLERR | POLLHUP)) {
        return 1;
    }
    if (nfds == 2 && (pfds[1].revents & (POLLIN | POLLERR | POLLHUP))) {
        return 2;
    }
    return 0;
}

int32_t secretd_spawn_detached(const char *exe_path, uint8_t show_flag) {
    if (exe_path == NULL || exe_path[0] == '\0') {
        return -1;
    }
    posix_spawn_file_actions_t actions;
    if (posix_spawn_file_actions_init(&actions) != 0) {
        return -1;
    }
    posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
    posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
    posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);

    posix_spawnattr_t attr;
    if (posix_spawnattr_init(&attr) != 0) {
        posix_spawn_file_actions_destroy(&actions);
        return -1;
    }
    posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETPGROUP);
    posix_spawnattr_setpgroup(&attr, 0);

    char *argv_show[5] = {(char *)exe_path, "desktop", "--foreground", "--show", NULL};
    char *argv_hide[4] = {(char *)exe_path, "desktop", "--foreground", NULL};
    char **argv = show_flag ? argv_show : argv_hide;

    pid_t pid = 0;
    int rc = posix_spawn(&pid, exe_path, &actions, &attr, argv, environ);
    posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&actions);
    return (rc == 0) ? 0 : -1;
}

int32_t secretd_socket_ports(int32_t fd, uint16_t *local_port, uint16_t *peer_port) {
    if (local_port == NULL || peer_port == NULL || fd < 0) {
        return -1;
    }
    struct sockaddr_in local_addr;
    socklen_t local_len = sizeof(local_addr);
    if (getsockname(fd, (struct sockaddr *)&local_addr, &local_len) != 0) {
        return -1;
    }
    struct sockaddr_in peer_addr;
    socklen_t peer_len = sizeof(peer_addr);
    if (getpeername(fd, (struct sockaddr *)&peer_addr, &peer_len) != 0) {
        return -1;
    }
    if (local_addr.sin_family != AF_INET || peer_addr.sin_family != AF_INET) {
        return -1;
    }
    *local_port = ntohs(local_addr.sin_port);
    *peer_port = ntohs(peer_addr.sin_port);
    return 0;
}

int32_t secretd_chmod_path(const char *path, uint32_t mode) {
    if (path == NULL) {
        return -1;
    }
    return (chmod(path, (mode_t)mode) == 0) ? 0 : -1;
}
