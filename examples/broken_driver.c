/* broken_driver.c — deliberately broken QNX code for RTGuard demos.
 * Every classic real-time mistake below should be flagged.
 * Do NOT ship code like this. */
#include <stdio.h>
#include <stdlib.h>
#include <sys/epoll.h>
#include <sys/neutrino.h>

static int epfd;

static void uart_isr_handler(void)
{
    char *buf = malloc(256);          /* heap in an ISR: unbounded latency */
    printf("uart interrupt!\n");      /* stdio in an ISR: can block */
    MsgSend(3, buf, 256, NULL, 0);    /* blocking send in an ISR */
    free(buf);
}

static void poll_loop(void)
{
    while (1) {
        /* busy-wait: burns a core and starves lower-priority threads */
        if (epfd > 0) {
            continue;
        }
    }
}

int main(void)
{
    epfd = epoll_create1(0);          /* Linux-only: not on QNX */
    ChannelCreate(0);                 /* unchecked kernel call */
    InterruptAttach(5, (void *)uart_isr_handler, NULL, 0, 0);
    poll_loop();
    return 0;
}
