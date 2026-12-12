/* sensor_server.c — a small, well-behaved QNX 8.0 message server.
 *
 * A hardware interrupt delivers a pulse to a channel; the server thread
 * blocks in MsgReceive, drains the (simulated) sensor and replies.
 * RTGuard should report no errors for this file.
 *
 * Build with QNX SDP 8.0:  qcc -Vgcc_ntoaarch64le -o sensor_server sensor_server.c
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/neutrino.h>
#include <sys/siginfo.h>

#define SENSOR_IRQ        42
#define PULSE_SENSOR      (_PULSE_CODE_MINAVAIL + 1)
#define MSG_READ_SENSOR   1

typedef struct {
    uint16_t type;
    int32_t  channel;
} sensor_msg_t;

static volatile int sensor_ready;

/* Interrupt handler: async-safe work only.  It just flags the event and
 * returns an event that delivers a pulse to the server thread. */
static const struct sigevent *sensor_isr_handler(void *area, int id)
{
    (void)area;
    (void)id;
    sensor_ready = 1;
    return (const struct sigevent *)area;
}

static int read_sensor(int channel, int32_t *value)
{
    if (channel < 0 || channel > 7) {
        return -1;
    }
    *value = 1000 + channel * 17; /* stand-in for a register read */
    return 0;
}

int main(void)
{
    int chid = ChannelCreate(0);
    if (chid == -1) {
        perror("ChannelCreate");
        return EXIT_FAILURE;
    }

    struct sigevent event;
    SIGEV_PULSE_INIT(&event, ConnectAttach(0, 0, chid, 0, 0),
                     SIGEV_PULSE_PRIO_INHERIT, PULSE_SENSOR, 0);

    if (ThreadCtl(_NTO_TCTL_IO, 0) == -1) {
        perror("ThreadCtl");
        return EXIT_FAILURE;
    }
    int iid = InterruptAttach(SENSOR_IRQ, sensor_isr_handler,
                              &event, sizeof(event), 0);
    if (iid == -1) {
        perror("InterruptAttach");
        return EXIT_FAILURE;
    }

    for (;;) {
        sensor_msg_t msg;
        int rcvid = MsgReceive(chid, &msg, sizeof(msg), NULL);
        if (rcvid == -1) {
            if (errno == EINTR) {
                continue;
            }
            perror("MsgReceive");
            break;
        }
        if (rcvid == 0) { /* pulse */
            InterruptUnmask(SENSOR_IRQ, iid);
            continue;
        }
        int32_t value = 0;
        int rc = read_sensor(msg.channel, &value);
        if (MsgReply(rcvid, rc == 0 ? EOK : EINVAL,
                     &value, sizeof(value)) == -1) {
            perror("MsgReply");
        }
    }
    (void)InterruptDetach(iid);
    (void)ChannelDestroy(chid);
    return EXIT_SUCCESS;
}
