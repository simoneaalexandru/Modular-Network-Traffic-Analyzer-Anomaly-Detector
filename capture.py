#Scriem un program care captureaza traficul de retea si il saveaza intr-un fisier pcap.
from scapy.all import *
import sys

#vreau un switch case care sa contina mai multe optiuni pentru modul de capturare a pachetelor
#daca apelam fara flaguri, sa se afiseze un meniu simplu cu toate flagurile posibili
#apoi sa se intample ceva pentru fiecare flag in parte, de exemplu daca apelam cu -i, sa trebuiasca sa alegem interfata de retea, daca punem si -c sa punem un count si asa mai departe

flag_list = ["-i", "-c", "-s", "-l"]#lista cu optiunile posibile
network_interface = "wlp1s0"#my laptop's network interface
save = False
save_file = ""
live = False

def print_flag_menu():
    print("You haven't used any flags. The available flags are: ")
    print("-i - choose the network interface")
    print("-c - choose how many packets do you want to capture")
    print("-s - save in a pcap file after closing the program")
    print("-l - run a live capture")

def main():
    number_of_flags = len(sys.argv) - 1
    
    if number_of_flags == 0:
        #the user didn't use any flags, we don't know what to do
        print_flag_menu()
    else:
        #we need to search through the flag list to see what flags were chosen
        for i in range(len(sys.argv)) :
            if sys.argv[i] in flag_list:
                match arg:
                    case "-i":
                        network_interface = sys.argv[i+1]
                    case "-c":
                        count = int(sys.argv[i+1])
                    case "-s":
                        save = True
                        save_file = sys.argv[i+1]
                    case "-l":
                        live = True

def app():
    iface = "wlp1s0"#interfata de retea a laptopului

    #cerem numarul de pachete pe care vrem sa le capturam
    count = input("Introduceti numarul de pachete pe care doriti sa le capturati: ")
    count = int(count)

    packets = sniff(iface = iface, prn = lambda x: x.summary(), count = count)

    #salvam pachetele capturate intr-un fisier pcap

    wrpcap("captured_packets.pcap", packets)

main()