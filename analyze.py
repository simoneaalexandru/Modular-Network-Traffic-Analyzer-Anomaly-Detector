#this is a script that will analyze the traffic that the capture.py captures and warn the user of any anomalies that it might find.
#for this project, the script will only detect 3 anomalies, SYN scans, ARP spoofing and DNS tunneling

from scapy.all import *

class TrafficAnalyzer:
    def __init__(self, packets):
        self.packets = packets

    def detectSYNScans(self):   #this function will search the packets for TCP SYN requests from the same IP address. If there are many request from the same IP address then the user will be alerted
        print("HERE HERE HERE")    
        count = 0
        current_IP = ""
        ports = []
        first_packet_time = 0.0
        for pkt in self.packets:
            if pkt.hashlayer(TCP) and pkt.hashlayer(IP):
                if pkt[TCP].flags == "S":

                    if pkt[TCP].dport not in ports:     #keep track of all the ports that were requested
                        ports.append(pkt[TCP].dport)

                    if count == 0:                      #if this is the first packet of the sequence we set the parameters
                        first_packet_time = pkt.time
                        current_IP = pkt[IP].src
                        count+=1
                    elif pkt[IP].src == current_IP:     #check for the IP to see if the sequence continues
                        if count > 15:
                            if pkt.time - first_packet_time < 5 and (len(ports) > 15):
                                print(f"[ALERT]SYN scan detected from ip: {pkt[IP].src}[ALERT]")

                        count+=1
                    else:                               #reset everything if the sequence is interupted
                        count = 0
                        first_packet_time = 0.0
                        ports = []
                        


