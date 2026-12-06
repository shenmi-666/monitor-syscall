#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/uio.h>
#include <sys/syscall.h>
#include <elf.h>

#define COLOR_RESET   "\033[0m"
#define COLOR_RED     "\033[1;31m"
#define COLOR_GREEN   "\033[1;32m"
#define COLOR_YELLOW  "\033[1;33m"
#define COLOR_BLUE    "\033[1;34m"
#define COLOR_CYAN    "\033[1;36m"
#define COLOR_MAGENTA "\033[1;35m"
#define COLOR_WHITE   "\033[1;37m"

// 设为1：只输出文件操作类syscall，屏蔽read/write/futex等大量噪音；0输出全部
#define SHOW_ONLY_FILE_OP  0

static const long file_syscalls[] = {
    56,  // openat
    35,  // unlinkat
    79,  // newfstatat
    78,  // readlinkat
    276, // renameat2
    439, // faccessat2
    221, // execve
    -1
};

typedef struct {
    long num;
    const char *name;
} SyscallEntry;

static const SyscallEntry syscall_table[] = {
    {0,"io_setup"},{1,"io_destroy"},{2,"io_submit"},{3,"io_cancel"},{4,"io_getevents"},
    {5,"setxattr"},{6,"lsetxattr"},{7,"fsetxattr"},{8,"getxattr"},{9,"lgetxattr"},
    {10,"fgetxattr"},{11,"listxattr"},{12,"llistxattr"},{13,"flistxattr"},{14,"removexattr"},
    {15,"lremovexattr"},{16,"fremovexattr"},{17,"getcwd"},{18,"lookup_dcookie"},{19,"eventfd2"},
    {20,"epoll_create1"},{21,"epoll_ctl"},{22,"epoll_pwait"},{23,"dup"},{24,"dup3"},
    {25,"fcntl"},{26,"inotify_init1"},{27,"inotify_add_watch"},{28,"inotify_rm_watch"},{29,"ioctl"},
    {30,"ioprio_set"},{31,"ioprio_get"},{32,"flock"},{33,"mknodat"},{34,"mkdirat"},
    {35,"unlinkat"},{36,"symlinkat"},{37,"linkat"},{38,"renameat"},{39,"umount2"},
    {40,"mount"},{41,"pivot_root"},{42,"nfsservctl"},{43,"statfs"},{44,"fstatfs"},
    {45,"truncate"},{46,"ftruncate"},{47,"fallocate"},{48,"faccessat"},{49,"chdir"},
    {50,"fchdir"},{51,"chroot"},{52,"fchmod"},{53,"fchmodat"},{54,"fchownat"},
    {55,"fchown"},{56,"openat"},{57,"close"},{58,"vhangup"},{59,"pipe2"},
    {60,"quotactl"},{61,"getdents64"},{62,"lseek"},{63,"read"},{64,"write"},
    {65,"readv"},{66,"writev"},{67,"pread64"},{68,"pwrite64"},{69,"preadv"},
    {70,"pwritev"},{71,"sendfile"},{72,"pselect6"},{73,"ppoll"},{74,"signalfd4"},
    {75,"vmsplice"},{76,"splice"},{77,"tee"},{78,"readlinkat"},{79,"newfstatat"},
    {80,"fstat"},{81,"sync"},{82,"fsync"},{83,"fdatasync"},{84,"sync_file_range"},
    {85,"timerfd_create"},{86,"timerfd_settime"},{87,"timerfd_gettime"},{88,"utimensat"},{89,"acct"},
    {90,"capget"},{91,"capset"},{92,"personality"},{93,"exit"},{94,"exit_group"},
    {95,"waitid"},{96,"set_tid_address"},{97,"unshare"},{98,"futex"},{99,"set_robust_list"},
    {100,"get_robust_list"},{101,"nanosleep"},{102,"getitimer"},{103,"setitimer"},{104,"kexec_load"},
    {105,"init_module"},{106,"delete_module"},{107,"timer_create"},{108,"timer_gettime"},{109,"timer_getoverrun"},
    {110,"timer_settime"},{111,"timer_delete"},{112,"clock_settime"},{113,"clock_gettime"},{114,"clock_getres"},
    {115,"clock_nanosleep"},{116,"syslog"},{117,"ptrace"},{118,"sched_setparam"},{119,"sched_setscheduler"},
    {120,"sched_getscheduler"},{121,"sched_getparam"},{122,"sched_setaffinity"},{123,"sched_getaffinity"},{124,"sched_yield"},
    {125,"sched_get_priority_max"},{126,"sched_get_priority_min"},{127,"sched_rr_get_interval"},{128,"restart_syscall"},{129,"kill"},
    {130,"tkill"},{131,"tgkill"},{132,"sigaltstack"},{133,"rt_sigsuspend"},{134,"rt_sigaction"},
    {135,"rt_sigprocmask"},{136,"rt_sigpending"},{137,"rt_sigtimedwait"},{138,"rt_sigqueueinfo"},{139,"rt_sigreturn"},
    {140,"setpriority"},{141,"getpriority"},{142,"reboot"},{143,"setregid"},{144,"setgid"},
    {145,"setreuid"},{146,"setuid"},{147,"setresuid"},{148,"getresuid"},{149,"setresgid"},
    {150,"getresgid"},{151,"setfsuid"},{152,"setfsgid"},{153,"times"},{154,"setpgid"},
    {155,"getpgid"},{156,"getsid"},{157,"setsid"},{158,"getgroups"},{159,"setgroups"},
    {160,"uname"},{161,"sethostname"},{162,"setdomainname"},{163,"getrlimit"},{164,"setrlimit"},
    {165,"getrusage"},{166,"umask"},{167,"prctl"},{168,"getcpu"},{169,"gettimeofday"},
    {170,"settimeofday"},{171,"adjtimex"},{172,"getpid"},{173,"getppid"},{174,"getuid"},
    {175,"geteuid"},{176,"getgid"},{177,"getegid"},{178,"gettid"},{179,"sysinfo"},
    {180,"mq_open"},{181,"mq_unlink"},{182,"mq_timedsend"},{183,"mq_timedreceive"},{184,"mq_notify"},
    {185,"mq_getsetattr"},{186,"msgget"},{187,"msgctl"},{188,"msgrcv"},{189,"msgsnd"},
    {190,"semget"},{191,"semctl"},{192,"semtimedop"},{193,"semop"},{194,"shmget"},
    {195,"shmctl"},{196,"shmat"},{197,"shmdt"},{198,"socket"},{199,"socketpair"},
    {200,"bind"},{201,"listen"},{202,"accept"},{203,"connect"},{204,"getsockname"},
    {205,"getpeername"},{206,"sendto"},{207,"recvfrom"},{208,"setsockopt"},{209,"getsockopt"},
    {210,"shutdown"},{211,"sendmsg"},{212,"recvmsg"},{213,"readahead"},{214,"brk"},
    {215,"munmap"},{216,"mremap"},{217,"add_key"},{218,"request_key"},{219,"keyctl"},
    {220,"clone"},{221,"execve"},{222,"mmap"},{223,"fadvise64"},{224,"swapon"},
    {225,"swapoff"},{226,"mprotect"},{227,"msync"},{228,"mlock"},{229,"munlock"},
    {230,"mlockall"},{231,"munlockall"},{232,"mincore"},{233,"madvise"},{234,"remap_file_pages"},
    {235,"mbind"},{236,"get_mempolicy"},{237,"set_mempolicy"},{238,"migrate_pages"},{239,"move_pages"},
    {240,"rt_tgsigqueueinfo"},{241,"perf_event_open"},{242,"accept4"},{243,"recvmmsg"},{260,"wait4"},
    {261,"prlimit64"},{262,"fanotify_init"},{263,"fanotify_mark"},{264,"name_to_handle_at"},{265,"open_by_handle_at"},
    {266,"clock_adjtime"},{267,"syncfs"},{268,"setns"},{269,"sendmmsg"},{270,"process_vm_readv"},
    {271,"process_vm_writev"},{272,"kcmp"},{273,"finit_module"},{274,"sched_setattr"},{275,"sched_getattr"},
    {276,"renameat2"},{277,"seccomp"},{278,"getrandom"},{279,"memfd_create"},{280,"bpf"},
    {281,"execveat"},{282,"userfaultfd"},{283,"membarrier"},{284,"mlock2"},{285,"copy_file_range"},
    {286,"preadv2"},{287,"pwritev2"},{288,"pkey_mprotect"},{289,"pkey_alloc"},{290,"pkey_free"},
    {291,"statx"},{292,"io_pgetevents"},{293,"rseq"},
    {424,"pidfd_send_signal"},{425,"io_uring_setup"},{426,"io_uring_enter"},{427,"io_uring_register"},
    {428,"open_tree"},{429,"move_mount"},{430,"fsopen"},{431,"fsconfig"},{432,"fsmount"},
    {433,"fspick"},{434,"pidfd_open"},{435,"clone3"},{436,"close_range"},{437,"openat2"},
    {438,"pidfd_getfd"},{439,"faccessat2"},{440,"process_madvise"},{441,"epoll_pwait2"},
    {442,"mount_setattr"},{443,"quotactl_fd"},{444,"landlock_create_ruleset"},{445,"landlock_add_rule"},
    {446,"landlock_restrict_self"},{447,"memfd_secret"},{448,"process_mrelease"},
    {-1, NULL}
};

const char *get_syscall_name(long num) {
    for (int i = 0; syscall_table[i].name != NULL; i++) {
        if (syscall_table[i].num == num) return syscall_table[i].name;
    }
    return "未知调用";
}

const char *get_color_by_num(long num) {
    if (num >= 63 && num <= 70) return COLOR_GREEN;
    if (num >= 198 && num <= 212) return COLOR_CYAN;
    if (num >= 214 && num <= 233) return COLOR_MAGENTA;
    if (num == 93 || num == 94) return COLOR_RED;
    if (num >= 129 && num <= 131) return COLOR_YELLOW;
    return COLOR_WHITE;
}

static int is_file_syscall(long no) {
    for(int i=0; file_syscalls[i]!=-1; i++){
        if(file_syscalls[i]==no) return 1;
    }
    return 0;
}

// 从目标进程读取以'\0'结尾字符串，用syscall绕过bionic缺少声明的问题
int read_proc_string(pid_t pid, unsigned long long remote_ptr, char *out, size_t out_sz)
{
    if(remote_ptr == 0 || out == NULL || out_sz ==0) return -1;
    memset(out,0,out_sz);
    struct iovec local;
    struct iovec remote;
    local.iov_base  = out;
    local.iov_len   = out_sz -1;
    remote.iov_base = (void*)(uint64_t)remote_ptr;
    remote.iov_len  = out_sz -1;
    ssize_t ret = syscall(__NR_process_vm_readv, pid, &local,1, &remote,1,0);
    if(ret <=0) return -1;
    return 0;
}

void print_banner() {
    printf("\n");
    printf(COLOR_CYAN "  ╔═════════════════════════════════════════════════╗\n" COLOR_RESET);
    printf(COLOR_CYAN "  ║  " COLOR_YELLOW "Ptrace系统调用监视器(带参数)" COLOR_CYAN "              ║\n" COLOR_RESET);
    printf(COLOR_CYAN "  ╚═════════════════════════════════════════════════╝\n" COLOR_RESET);
    printf("\n");
}

int main(void) {
    pid_t target;
    int status;
    long call_count = 0;

    long pending_sysno = -1;
    unsigned long long a0,a1,a2,a3,a4,a5;

    print_banner();
    printf(COLOR_YELLOW "  输入进程 PID: " COLOR_WHITE);
    if (scanf("%d", &target) != 1 || target <= 0) {
        printf(COLOR_RED "\n  [错误] 输入的 PID 无效！\n" COLOR_RESET);
        return 1;
    }
    printf(COLOR_RESET "\n");
    printf(COLOR_BLUE "  [信息] " COLOR_WHITE "正在附加到进程 PID %d ...\n" COLOR_RESET, target);

    if (ptrace(PTRACE_ATTACH, target, NULL, NULL) < 0) {
        printf(COLOR_RED "  [失败] 附加进程失败: %s\n" COLOR_RESET, strerror(errno));
        printf(COLOR_YELLOW "  [提示] 需要root权限，确认PID存在\n" COLOR_RESET);
        return 1;
    }
    waitpid(target, &status, 0);
    printf(COLOR_GREEN "  [成功] 已附加到进程 PID %d\n" COLOR_RESET, target);
    printf(COLOR_BLUE "  [开始] 监控系统调用 (Ctrl+C退出)\n\n" COLOR_RESET);

    ptrace(PTRACE_SETOPTIONS, target, NULL, PTRACE_O_TRACESYSGOOD);

    struct user_pt_regs regs;
    struct iovec iov;
    iov.iov_base = &regs;
    iov.iov_len  = sizeof(regs);

    while (1) {
        if (ptrace(PTRACE_SYSCALL, target, NULL, NULL) < 0) {
            printf(COLOR_RED "\n  [错误] ptrace异常: %s\n" COLOR_RESET, strerror(errno));
            break;
        }
        if (waitpid(target, &status, 0) < 0) {
            printf(COLOR_RED "\n  [错误] waitpid失败: %s\n" COLOR_RESET, strerror(errno));
            break;
        }
        if (WIFEXITED(status)) {
            printf(COLOR_YELLOW "\n  [信息] 进程 %d 已退出 (退出码: %d)\n" COLOR_RESET,
                   target, WEXITSTATUS(status));
            break;
        }
        if (WIFSIGNALED(status)) {
            printf(COLOR_YELLOW "\n  [信息] 进程 %d 被信号 %d 终止\n" COLOR_RESET,
                   target, WTERMSIG(status));
            break;
        }
        if (! (WIFSTOPPED(status) && (WSTOPSIG(status) & 0x80)) ){
            continue;
        }

        if(ptrace(PTRACE_GETREGSET, target, (void*)(long)NT_PRSTATUS, &iov) <0){
            printf(COLOR_RED "读取寄存器失败 %s\n" COLOR_RESET,strerror(errno));
            break;
        }

        long sysno = (long)regs.regs[8];

        if(pending_sysno == -1){
            pending_sysno = sysno;
            a0 = regs.regs[0];
            a1 = regs.regs[1];
            a2 = regs.regs[2];
            a3 = regs.regs[3];
            a4 = regs.regs[4];
            a5 = regs.regs[5];
        }else{
            // 过滤开关
            if(SHOW_ONLY_FILE_OP && !is_file_syscall(pending_sysno)){
                pending_sysno = -1;
                continue;
            }
            call_count++;
            long ret_val = (long)regs.regs[0];
            const char *sname = get_syscall_name(pending_sysno);
            const char *color = get_color_by_num(pending_sysno);

            char strbuf[256]={0};
            if(pending_sysno == 56){      // openat fd, path
                read_proc_string(target, a1, strbuf, sizeof strbuf);
            }
            if(pending_sysno == 221){     // execve path
                read_proc_string(target, a0, strbuf, sizeof strbuf);
            }
            if(pending_sysno == 35){      // unlinkat fd, path
                read_proc_string(target, a1, strbuf, sizeof strbuf);
            }
            if(pending_sysno == 79){      // newfstatat fd, path
                read_proc_string(target, a1, strbuf, sizeof strbuf);
            }
            if(pending_sysno == 78){      // readlinkat fd, path
                read_proc_string(target, a1, strbuf, sizeof strbuf);
            }
            if(pending_sysno == 276){     // renameat2 oldpath
                read_proc_string(target, a1, strbuf, sizeof strbuf);
            }
            if(pending_sysno == 439){     // faccessat2 fd, path
                read_proc_string(target, a1, strbuf, sizeof strbuf);
            }

            printf("%s[%06ld] syscall %s(" COLOR_RESET,COLOR_BLUE,call_count,sname);
            printf("0x%llx,0x%llx,0x%llx,0x%llx,0x%llx,0x%llx",a0,a1,a2,a3,a4,a5);
            if(strbuf[0] != '\0'){
                printf(" | str:\"%s\"",strbuf);
            }
            printf(") = %ld\n",ret_val);

            pending_sysno = -1;
        }
    }

    printf(COLOR_CYAN "\n  总共捕获 %ld 次系统调用\n" COLOR_RESET, call_count);
    ptrace(PTRACE_DETACH, target, NULL, NULL);
    printf(COLOR_BLUE "  已解除附加\n\n" COLOR_RESET);
    return 0;
}