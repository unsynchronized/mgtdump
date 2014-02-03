#include <stdio.h>
#include <stdlib.h>
#include <err.h>
#include <pcap/pcap.h>
#include <string.h>

void pkt_callback(u_char *user, const struct pcap_pkthdr *h, const u_char *bytes) {
    printf("pkt_callbackn\n");
}

int main(int argc, char * const argv[]) {
    if(argc < 2) {
        errx(1, "usage: %s device", argv[0]);
    }
    const char * const devname = argv[1];
    char errbuf[PCAP_ERRBUF_SIZE+1];

    memset(errbuf, 0, sizeof(errbuf));
    //pcap_t *pcap = pcap_open_live(devname, 1, 1, 0, errbuf);
    pcap_t *pcap = pcap_create(devname, errbuf);
    if(pcap == NULL) {
        errx(1, "couldn't open device: %s", errbuf);
    }
    if(pcap_set_rfmon(pcap, 1) != 0) {
        errx(1, "error setting monitor mode: %s", pcap_geterr(pcap));
    }
    if(pcap_set_promisc(pcap, 1) != 0) {
        errx(1, "error setting promisc mode: %s", pcap_geterr(pcap));
    }
    if(pcap_set_snaplen(pcap, 65535) != 0) {
        errx(1, "error setting snaplen: %s", pcap_geterr(pcap));
    }
    if(pcap_set_buffer_size(pcap, 2048 * 1024) != 0) {
        errx(1, "error setting snaplen: %s", pcap_geterr(pcap));
    }
    if(pcap_set_timeout(pcap, 250) != 0) {
        errx(1, "error setting read timeout: %s", pcap_geterr(pcap));
    }
    if(pcap_activate(pcap) != 0) {
        errx(1, "error activating pcap: %s", pcap_geterr(pcap));
    }

    if(pcap_set_datalink(pcap, DLT_IEEE802_11_RADIO_AVS) != 0) {
        warn("couldn't set AVS linktype: %s", pcap_geterr(pcap));
    }
    if(pcap_set_datalink(pcap, DLT_IEEE802_11_RADIO) != 0) {
        errx(1, "couldn't set AVS linktype: %s", pcap_geterr(pcap));
    }
    struct bpf_program bpfp;
    memset(&bpfp, 0, sizeof(bpfp));
    if(pcap_compile(pcap, &bpfp, "type mgt subtype probe-req", 1, PCAP_NETMASK_UNKNOWN) != 0) {
        errx(1, "error compiling filter: %s", pcap_geterr(pcap));
    }
    if(pcap_setfilter(pcap, &bpfp) != 0) {
        errx(1, "error setting filter: %s", pcap_geterr(pcap));
    }
    pcap_freecode(&bpfp);



    int retval = pcap_loop(pcap, -1, pkt_callback, NULL);
    printf("pcap_loop retval: %d\n", retval);
    return 0;
}

