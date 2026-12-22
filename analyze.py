#this is a script that will analyze the traffic that the capture.py captures and warn the user of any anomalies that it might find.
#for this project, the script will only detect 3 anomalies, SYN scans, ARP spoofing and DNS tunneling

from scapy.all import *

class TrafficAnalyzer:
    def __init__(self, verbose=False):
        self.verbose = verbose
        self.packets = {}
    
    def analyze(self, pkt):
        #if self.verbose:
        print(pkt.summary())
        
        if pkt.haslayer(TCP) and pkt.haslayer(IP):
            self.detectSYNScans(pkt)


    def detectSYNScans(self, pkt):   #this function will search the packets for TCP SYN requests from the same IP address. If there are many request from the same IP address then the user will be alerted
        source_IP = pkt[IP].src

        if pkt[TCP].flags != "S":
            return

        if source_IP not in self.packets or (pkt.time - self.packets[source_IP]["first_pkt_time"]) > 5:
            self.packets[source_IP] = {"ports" : {pkt[TCP].dport}, "first_pkt_time" : pkt.time, "alerted" : False}
        else:
            self.packets[source_IP]["ports"].add(pkt[TCP].dport)
            if len(self.packets[source_IP]["ports"]) >= 15 and not self.packets[source_IP]["alerted"]:
                print(f"[ALERT] SYN scan detected at ip: {source_IP} [ALERT]")
                self.packets[source_IP]["alerted"] = True

    #def detectARPSpoofing(self, pkt): #this function will search the ARP requests for unexpected changes in the MAC addresses of the networks IP addresses.
        

 
           

                        


