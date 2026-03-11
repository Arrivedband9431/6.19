"""
autor: yali sommer
date: 2/25/2026
purpose: exercise 6.19 - port scanner
"""
import logging
import time

from scapy.layers.inet import IP, TCP
from scapy.sendrecv import sr1

apts = 1024  # amount_ports_to_scan - apts
# 65535 is the biggest port checker you can do
sp = 24  # sp -starting_port
target_ip = "10.110.102.80"  # target pc's ip (in this case my ip)

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[logging.FileHandler("my_port_scanner_log.log"), logging.StreamHandler()]
)
logger = logging.getLogger("my_port_scanner")


def create_sending_packet(i):
    try:
        send_packet = IP(dst=target_ip) / TCP(dport=i, flags="S", seq=100)

        logger.info(f"sending packet to IP {target_ip} and checking Port number: {i}")
        # print(f"sending packet to IP {target_ip} and checking Port number: {i}")

        cr = sr1(send_packet, timeout=2, verbose=False)  # cr stands for computer's_response

        logger.info("------------------------------------")
        logger.info(f"received packet from IP {target_ip} and Port number: {i}")
        # print(f"received packet back from IP {target_ip} and Port number:  {i}")
        logger.info("------------------------------------")

        check_n_analyze(cr)

    except Exception as e:
        logger.error(f"\n ----------------------- \n ERROR IS: {e} \n -----------------------")
        # print(f"\n ----------------------- \n ERROR IS: {e} \n -----------------------")
    finally:
        logger.info("finishing lines")


def check_n_analyze(cr):
    if cr:
        if cr.haslayer(TCP) and cr.getlayer(TCP).flags == 0x12:  # syn + ack in hex 2+16 = 18 --> in hexa 0x12
            logger.info(f"Port {cr} is **open** syn ack received")
        else:
            logger.info(f"Port {cr} is closed or blocked")
    else:
        logger.info("lost packets no response")


def main():
    i = sp
    while i < apts:
        create_sending_packet(i)
        i += 1
        time.sleep(0.1)  # adding delay


if __name__ == "__main__":
    main()
