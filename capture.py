from scapy.all import *
import sys
from analyze import TrafficAnalyzer

network_interface = "wlp1s0"#my laptop's network interface
flag_list = ["-f", "-l", "-s"]

#function for printing the option menu
def print_flag_menu():
    print("You haven't used any flags. The available flags are: ")
    print("-f - process traffic from a pcap file")
    print("-l - run a live capture")
    print("-s - save in a pcap file after closing the program")

#function for capturing the live traffic on the chosen network interface
def capture_live(save, save_file, network_interface):
    print("Press Ctr+C to stop the capture.")
    packets = sniff(iface = network_interface, prn = lambda x: x.summary())#start the live capture
    test_packets = TrafficAnalyzer(packets)
    test_packets.detectSYNScans()
    if save == True:
        wrpcap(save_file, packets)

#function that returns the traffic from a saved pcap file
def get_offline_capture(input_file):
    packets = rdpcap(input_file)
    return packets

#function for printing packets
def print_packets(packets):
    packets.summary()

#the main function
def main():

    save = False                    #boolean that is true when the user wants to save the file and false otherwise
    save_file = ""                  #a string that contains the name for the save file
    input_file = ""                 #a string that holds the name for the the input file
    live = False                    #a booleand that is true when the user wants the live traffic
    flag_list = ["-f", "-l", "-s"]  #list with all the flags

    number_of_flags = len(sys.argv) - 1
    
    if number_of_flags == 0:
        #the user didn't use any flags, we don't know what to do
        print_flag_menu()
    else:
        #we need to search through the flag list to see what flags were chosen
        for i in range(len(sys.argv)) :
            if sys.argv[i] in flag_list:
                match sys.argv[i]:
                    case "-f":
                        live = False
                        input_file = sys.argv[i+1]
                    case "-l":
                        live = True
                    case "-s":
                        save = True
                        save_file = sys.argv[i+1]

        if live:#start live capture
            network_interface = input("Choose a network interface: ")
            capture_live(save, save_file, network_interface)
        else:#process a pcap file
            packets = get_offline_capture(input_file)
            print_packets(packets)

main()  