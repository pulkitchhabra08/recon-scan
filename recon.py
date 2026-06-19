import whois
import dns.resolver
import requests
import socket
import nmap

print()
def get_whois_info(domain):
    print(f"\n{'='*50}")
    print(f"WHOIS INFO for {domain}")
    print(f"{'='*50}")
    try:
        info = whois.whois(domain)
        print(f"Registrar: {info.registrar}")
        print(f"Creation Date: {info.creation_date}")
        print(f"Expiration Date: {info.expiration_date}")
        print(f"Name Servers: {info.name_servers}")
    except Exception as e:
        print(f"Error fetching WHOIS: {e}")

def get_dns_records(domain):
    print(f"\n{'='*50}")
    print(f"DNS RECORDS for {domain}")
    print(f"{'='*50}")
    
    record_types = ['A', 'MX', 'NS', 'TXT']
    
    for rtype in record_types:
        try:
            answers = dns.resolver.resolve(domain, rtype)
            print(f"\n{rtype} Records:")
            for rdata in answers:
                print(f"  {rdata}")
        except dns.resolver.NoAnswer:
            print(f"\n{rtype} Records: None found")
        except Exception as e:
            print(f"\n{rtype} Records: Error - {e}")

def enumerate_subdomains(domain):
    print(f"\n{'='*50}")
    print(f"SUBDOMAIN ENUMERATION for {domain}")
    print(f"{'='*50}")
    
    common_subs = ['www', 'mail', 'ftp', 'admin', 'blog', 'dev', 
                   'api', 'test', 'staging', 'shop', 'vpn', 'm',
                   'support', 'portal', 'webmail', 'ns1', 'ns2']
    
    found = []
    for sub in common_subs:
        subdomain = f"{sub}.{domain}"
        try:
            ip = socket.gethostbyname(subdomain)
            print(f"  [FOUND] {subdomain} -> {ip}")
            found.append(subdomain)
        except socket.gaierror:
            pass
    
    if not found:
        print("  No common subdomains found")
    
    return found
def detect_tech(domain):
    print(f"\n{'='*50}")
    print(f"TECH DETECTION for {domain}")
    print(f"{'='*50}")
    
    url = f"https://{domain}"
    try:
        response = requests.get(url, timeout=5)
        headers = response.headers
        
        print(f"Status Code: {response.status_code}")
        print(f"Server: {headers.get('Server', 'Not disclosed')}")
        print(f"X-Powered-By: {headers.get('X-Powered-By', 'Not disclosed')}")
        print(f"Content-Type: {headers.get('Content-Type', 'Unknown')}")
        
        # Quick CMS fingerprint checks
        body = response.text.lower()
        if 'wp-content' in body:
            print("Likely CMS: WordPress")
        elif 'shopify' in body:
            print("Likely CMS: Shopify")
        elif 'drupal' in body:
            print("Likely CMS: Drupal")
        else:
            print("CMS: Not identified")
            
    except Exception as e:
        print(f"Error fetching site: {e}")


def scan_ports(domain):
    print(f"\n{'='*50}")
    print(f"PORT SCAN for {domain}")
    print(f"{'='*50}")
    
    scanner = nmap.PortScanner()
    try:
        scanner.scan(domain, '1-1024', arguments='-sV')
        
        for host in scanner.all_hosts():
            print(f"\nHost: {host} ({scanner[host].hostname()})")
            print(f"State: {scanner[host].state()}")
            
            for proto in scanner[host].all_protocols():
                print(f"\nProtocol: {proto}")
                ports = scanner[host][proto].keys()
                for port in sorted(ports):
                    state = scanner[host][proto][port]['state']
                    service = scanner[host][proto][port]['name']
                    version = scanner[host][proto][port].get('version', '')
                    print(f"  Port {port}: {state} - {service} {version}")
                    
    except Exception as e:
        print(f"Error scanning: {e}")


if __name__ == "__main__":
    target = input("Enter domain to recon (e.g. example.com): ")
    get_whois_info(target)
    get_dns_records(target)
    enumerate_subdomains(target)
    detect_tech(target)
    scan_ports(target)

