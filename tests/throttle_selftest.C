// Exercises the throttling defense's cgroup actuation on the real cgroup
// tree: confines a child process, caps its policy cgroup, restores both and
// checks every step. Run as root: make selftest
#include "../eauditd.h"

#include <cstdio>
#include <cstring>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

int main() {
   if (geteuid() != 0) {
      fprintf(stderr, "throttle_selftest must run as root\n");
      return 2;
   }
   pid_t child = fork();
   if (child < 0) {
      perror("fork");
      return 2;
   }
   if (child == 0) {
      for (;;)
         pause();
   }
   int rv = throttle_self_test(child);
   kill(child, SIGKILL);
   waitpid(child, nullptr, 0);
   if (rv < 0) {
      fprintf(stderr, "throttle_selftest: FAILED (%s)\n", strerror(-rv));
      return 1;
   }
   printf("throttle_selftest: confined, capped and restored process %d\n", child);
   return 0;
}
