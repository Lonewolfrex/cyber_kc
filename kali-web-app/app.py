import eventlet
eventlet.monkey_patch()

from flask import Flask, render_template
import socket
import subprocess
import xml.etree.ElementTree as ET
from flask_socketio import SocketIO, emit

app = Flask(__name__)
app.config['SECRET_KEY'] = 'secret!'
socketio = SocketIO(app)

def parse_nmap_xml(xml_data):
    root = ET.fromstring(xml_data)
    output_lines = []

    for host in root.findall('host'):
        addr_el = host.find('address')
        addr = addr_el.get('addr') if addr_el is not None else 'Unknown'
        status_el = host.find('status')
        status = status_el.get('state') if status_el is not None else 'unknown'
        output_lines.append(f"Host: {addr} ({status})")

        ports = host.find('ports')
        if ports is not None:
            for port in ports.findall('port'):
                portid = port.get('portid')
                protocol = port.get('protocol')
                state_el = port.find('state')
                state = state_el.get('state') if state_el is not None else 'unknown'
                service_el = port.find('service')
                service = service_el.get('name') if service_el is not None else ''
                version = service_el.get('version') if service_el is not None and 'version' in service_el.attrib else ''
                line = f"Port {portid}/{protocol}: {state} — Service: {service} {version}".strip()
                output_lines.append(line)

        os = host.find('os')
        if os is not None:
            osmatch = os.find('osmatch')
            if osmatch is not None:
                output_lines.append(f"OS Guess: {osmatch.get('name')} (Accuracy: {osmatch.get('accuracy')}%)")

    return "\n".join(output_lines)

@socketio.on('start_scan')
def handle_start_scan(data):
    domain = data.get('domain')
    try:
        ip_addr = socket.gethostbyname(domain)
        emit('dns_result', {'message': f'{domain} resolved to {ip_addr}', 'ip': ip_addr})

        cmd = ['nmap', '-A', '-T4', ip_addr, '-oX', '-']
        process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        xml_output, _ = process.communicate()

        formatted_output = parse_nmap_xml(xml_output)
        emit('nmap_output', {'line': formatted_output})
        emit('nmap_complete', {'message': 'Nmap scan completed.'})

    except Exception as e:
        emit('error', {'message': f'Error: {e}'})


@socketio.on('start_gobuster_scan')
def handle_start_gobuster_scan(data):
    ip_addr = data.get('ip')
    wordlist = data.get('wordlist', '/usr/share/wordlists/dirb/common.txt')

    if not ip_addr:
        emit('gobuster_error', {'message': 'IP address is required from DNS lookup'})
        return

    try:
        url = f"http://{ip_addr}/"
        cmd = ['gobuster', 'dir', '-u', url, '-w', wordlist, '-t', '10', '-q']
        process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)

        for line in iter(process.stdout.readline, ''):
            if line:
                emit('gobuster_output', {'line': line.strip()})
        process.stdout.close()
        process.wait()
        emit('gobuster_complete', {'message': 'Gobuster scan completed.'})

    except Exception as e:
        emit('gobuster_error', {'message': f'Error: {e}'})


@app.route('/', methods=['GET'])
def index():
    return render_template('index.html')


if __name__ == '__main__':
    socketio.run(app, debug=True, host='0.0.0.0', port=5000)
