import base64
import dns.rdatatype
import socket 
import argparse
from typing import Dict
from scapy.all import DNS, DNSQR 
from scapy.all import * 
import requests


class DNSforwarder:
    #Address the forwarder listens on. The --listen argument overrides it.
    SERVER_VM_IP = "0.0.0.0"
    BUFFER_SIZE = 1024
    DISCONNECT_MESSAGE = "Disconnect"
    request_id = ''
    url_requested = ''
    query_type = ''
    action_performed = ''
    client_address = ()
    client_message_bytes_format = b' '
    dns_resolver_resp_bytesform = b' '
    doh_resolver_resp_bytesform = b' '

    send_forged_msg_flag = ' '

    UDP_server_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    #Function to create a UDP socket
    def create_udp_serv_sock(self):
        port = 53
        addr = (self.SERVER_VM_IP, port)
        self.UDP_server_sock.bind(addr)
        print(f"[SERVER started] Server is listening on UDP {self.SERVER_VM_IP}:{port}")

    #Function to accept data sent by the client to the UDP socket and store the domain name, query type 
    #and request ID of the DNS request, in seperate variables.
    def accept_client_input(self) :   
        connected = True
        while connected:
            self.client_message_bytes_format, self.client_address = self.UDP_server_sock.recvfrom(self.BUFFER_SIZE)
            dns_message_bytes_format = DNS(self.client_message_bytes_format)

            #Extracting domain name from the DNS request
            URL_requested_bytes_format = dns_message_bytes_format[DNSQR].qname
            #Below line returns the URL, however it has an extra '.' at the end, for eg. 'www.example.com.'
            self.url_requested = URL_requested_bytes_format.decode('utf8')
            #Removing the full stop present at the end of the string
            self.url_requested = self.url_requested[:-1]

            #Extracting query type of the DNS request
            query_type_rdatatype_format = dns_message_bytes_format[DNSQR].qtype
            self.query_type = dns.rdatatype.to_text(query_type_rdatatype_format)

            #Extracting ID of the DNS request
            self.request_id = dns_message_bytes_format.id

            connected = False

    #Function for checking the domain name against the deny list file and based on this :
    #1) Update variable of 'action_performed' flag used for creating log files.
    #2) Update value of 'send_forged_msg_flag' used for accordingly deciding whether actual DNS resolver needs 
    #   to be contacted or a forged DNS message needs to be sent.
    def check_deny_file(self, deny_file_path, url_requested) :
        with open(deny_file_path, 'r') as file:
                # read the deny list as one domain name per line (blank lines ignored, case ignored)
                denied_names = [line.strip().lower() for line in file if line.strip()]
                # check if given domain name is present in the file and update value of action_performed variable accordingly.
                if url_requested.lower() in denied_names:
                    self.send_forged_msg_flag = 'Y'
                    print(f"Given URL {url_requested} is not allowed")
                    self.action_performed = 'DENY'
                else:
                    self.send_forged_msg_flag = 'N'
                    print(f"Given URL {url_requested} is allowed")
                    self.action_performed = 'ALLOW'

    def update_log_file(self, log_file_path, url_requested, query_type, action_performed) :
        append_string = url_requested + ' ' + query_type + ' ' + action_performed
        print(f"This entry would be added to the log file : {append_string}")
        #The log file is optional (-l). Without it the entry is only printed.
        if log_file_path == None :
            return
        with open(log_file_path, "a") as file: 
            file.write(f"{append_string}\n")      

    #Function to create a UDP client socket, for forwarding the DNS request to the DNS resolver and also fetching the response.
    def create_udp_client_sock(self, dns_server_ip, dns_req_msg):
        dest_port = 53
        dest_socket = (dns_server_ip, dest_port)
        UDP_client_sock = socket.socket(family=socket.AF_INET, type=socket.SOCK_DGRAM)
        print("[CLIENT started] UDP client socket has been created.")

        print("Sending DNS request message to the DNS resolver.")
        UDP_client_sock.sendto(dns_req_msg, dest_socket)

        self.dns_resolver_resp_bytesform, address = UDP_client_sock.recvfrom(self.BUFFER_SIZE)
        print("Response received from DNS resolver in bytes format: ", self.dns_resolver_resp_bytesform)

        #resolver_resp_dns_form = DNS(self.dns_resolver_resp_bytesform)
        #print("Response received from DNS resolver using DNS function: ", resolver_resp_dns_form.show())

    #Function to create a TCP client socket, for forwarding the DNS request to a DoH resolver and also fetching the response.
    def create_tcp_client_sock(self, doh_server_ip):
        dest_port = 443
        dest_socket = (doh_server_ip, dest_port)

        TCP_client_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        TCP_client_sock.connect(dest_socket)

        print("[CLIENT started] TCP client socket has been created.")
        #RFC 8484: the DNS message goes into the URL as base64url (URL-safe alphabet), without padding.
        dns_msg_base64encode_format = base64.urlsafe_b64encode(self.client_message_bytes_format).decode('utf8')
        #print("Base64 encoded :", dns_msg_base64encode_format)

        doh_req_url = f"https://{doh_server_ip}:{dest_port}/dns-query?dns={dns_msg_base64encode_format}"
        #Below line removes all the unnecessary '=' signs present at the end of the DoH request URL.
        doh_req_url = doh_req_url.rstrip('=')
        print("Final DoH request URL is :", doh_req_url)

        print("Sending HTTPS request message to the DoH resolver.")
        doh_resolver_resp = requests.get(doh_req_url)
        print("Response received from DoH resolver. Status code:", doh_resolver_resp.status_code)

        self.doh_resolver_resp_bytesform = doh_resolver_resp.content
        print("Content of DoH resolver's response in bytes format : ", self.doh_resolver_resp_bytesform)

        #doh_resolver_resp_dns_format = DNS(self.doh_resolver_resp_bytesform)
        #print("Content of DoH resolver's response in DNS format : ", doh_resolver_resp_dns_format.show())

    #Function to send the DNS response received from the DNS/DoH resolvers, back to the client.
    def send_dns_resp_to_client(self, response):
        print("Sending DNS response to the DIG client :", self.client_address)
        self.UDP_server_sock.sendto(response, self.client_address)


if(__name__ == "__main__" ):

    #Creating object of the above DNSForwarder class.
    dnsF_obj = DNSforwarder()

    parser = argparse.ArgumentParser(description='DNS Forwarding')
    parser.add_argument('-d', dest='DST_IP', help='Destination DNS server IP' , required = False)
    parser.add_argument('-f', dest='DENY_LIST_FILE', help='File containing domains to block' , required = True)
    parser.add_argument('-l', dest='LOG_FILE', help='Append-only log file'  , required = False)
    parser.add_argument('--doh', help='Use default upstream DoH server', action = 'store_true', default = None, required = False)
    parser.add_argument('--doh_server', dest='DOH_SERVER', help='Use this upstream DoH server' , required = False)
    parser.add_argument('--listen', dest='LISTEN_IP', help='Address to listen on (default: all interfaces)' , default = '0.0.0.0', required = False)

    args = parser.parse_args()

    deny_file_path = args.DENY_LIST_FILE
    log_file_path = args.LOG_FILE
    dns_server_ip = args.DST_IP
    doh_server_ip = args.DOH_SERVER
    dnsF_obj.SERVER_VM_IP = args.LISTEN_IP

    default_doh_server_ip = '8.8.8.8'

    if args.DST_IP != None :
        
        #Create a UDP server socket
        dnsF_obj.create_udp_serv_sock()
 
        while True :
            #Keep on listening for requests on the UDP socket.
            dnsF_obj.accept_client_input()

            print(f"\nChecking if URL {dnsF_obj.url_requested} entered is allowed using file:", deny_file_path) 
            dnsF_obj.check_deny_file(deny_file_path, dnsF_obj.url_requested)

            dnsF_obj.update_log_file(log_file_path, dnsF_obj.url_requested, dnsF_obj.query_type, dnsF_obj.action_performed)

            #If send_forged_msg_flag is 'N', then given domain name is NOT present in deny list file. 
            #So that domain name is allowed and must be sent to DNS resolver.
            if dnsF_obj.send_forged_msg_flag == 'N' :
                print(f"Query would be forwarded to the DNS server : {dns_server_ip}")
                dnsF_obj.create_udp_client_sock(dns_server_ip, dnsF_obj.client_message_bytes_format)
                dnsF_obj.send_dns_resp_to_client(dnsF_obj.dns_resolver_resp_bytesform)

            #If send_forged_msg_flag is 'Y', then given domain name IS present in deny list file. 
            #So that domain name is not allowed and a forged DNS response should be sent to the client.
            if dnsF_obj.send_forged_msg_flag == 'Y' :
                print("Since given domain name is not allowed, creating and sending forged DNS response to the client.")
                forged_DNS_resp = DNS(id = dnsF_obj.request_id, qr=1, rd=1, ra=1, rcode = 3, qd=DNSQR(qname = dnsF_obj.url_requested, qtype = dnsF_obj.query_type))
                forged_DNS_resp_bytes_form = bytes(forged_DNS_resp)
                dnsF_obj.send_dns_resp_to_client(forged_DNS_resp_bytes_form)

        
    if args.doh != None :
        
        dnsF_obj.create_udp_serv_sock()
    
        while True :
            #Keep on listening for requests on the UDP socket.
            dnsF_obj.accept_client_input()

            print(f"\nChecking if domain name {dnsF_obj.url_requested} entered is allowed using file:", deny_file_path)
            dnsF_obj.check_deny_file(deny_file_path, dnsF_obj.url_requested)
            dnsF_obj.update_log_file(log_file_path, dnsF_obj.url_requested, dnsF_obj.query_type, dnsF_obj.action_performed)
            
            #If send_forged_msg_flag is 'N', then given domain name is NOT present in deny list file. 
            #So that domain name is allowed and must be sent to DoH resolver.
            if dnsF_obj.send_forged_msg_flag == 'N' :
                print(f"Query would be forwarded to DoH resolver : {default_doh_server_ip}")
                dnsF_obj.create_tcp_client_sock(default_doh_server_ip)
                dnsF_obj.send_dns_resp_to_client(dnsF_obj.doh_resolver_resp_bytesform)

            #If send_forged_msg_flag is 'Y', then given domain name IS present in deny list file. 
            #So that domain name is not allowed and a forged DoH response should be sent to the client.
            if dnsF_obj.send_forged_msg_flag == 'Y' :
                print("Since given domain name is not allowed, creating and sending forged DNS response to the client.")
                forged_DNS_resp = DNS(id = dnsF_obj.request_id, qr=1, rd=1, ra=1, rcode = 3, qd=DNSQR(qname = dnsF_obj.url_requested, qtype = dnsF_obj.query_type))
                forged_DNS_resp_bytes_form = bytes(forged_DNS_resp)
                dnsF_obj.send_dns_resp_to_client(forged_DNS_resp_bytes_form)     

    if args.DOH_SERVER != None :

        dnsF_obj.create_udp_serv_sock()

        while True :
            #Keep on listening for requests on the UDP socket.
            dnsF_obj.accept_client_input()

            print(f"\nChecking if domain name {dnsF_obj.url_requested} entered is allowed using file:", deny_file_path)
            dnsF_obj.check_deny_file(deny_file_path, dnsF_obj.url_requested)
            dnsF_obj.update_log_file(log_file_path, dnsF_obj.url_requested, dnsF_obj.query_type, dnsF_obj.action_performed)

            if dnsF_obj.send_forged_msg_flag == 'N' :
                print(f"Query would be forwarded to DoH resolver : {doh_server_ip}")
                dnsF_obj.create_tcp_client_sock(doh_server_ip)
                dnsF_obj.send_dns_resp_to_client(dnsF_obj.doh_resolver_resp_bytesform)

            if dnsF_obj.send_forged_msg_flag == 'Y' :
                print("Since given domain name is not allowed, creating and sending forged DNS response to the client.")
                forged_DNS_resp = DNS(id = dnsF_obj.request_id, qr=1, rd=1, ra=1, rcode = 3, qd=DNSQR(qname = dnsF_obj.url_requested, qtype = dnsF_obj.query_type))
                forged_DNS_resp_bytes_form = bytes(forged_DNS_resp)
                dnsF_obj.send_dns_resp_to_client(forged_DNS_resp_bytes_form)
        

    if args.DST_IP == None and args.doh == None and args.DOH_SERVER == None :
        print("Enter at least one of -d or --doh or --doh_server")
