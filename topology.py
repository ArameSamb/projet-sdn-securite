#!/usr/bin/env python3
import sys
import time
from mininet.net import Mininet
from mininet.node import RemoteController, OVSKernelSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info

def run_network(mode="cli"):
    net = Mininet(controller=RemoteController, switch=OVSKernelSwitch)

    info("*** Ajout du contrôleur POX (127.0.0.1:6633)\n")
    c0 = net.addController('c0', controller=RemoteController, ip='127.0.0.1', port=6633)

    info("*** Ajout du switch s1\n")
    s1 = net.addSwitch('s1', protocols='OpenFlow10')

    info("*** Ajout des hôtes c1, web, atk\n")
    c1 = net.addHost('c1', ip='10.0.0.1/24', mac='00:00:00:00:00:01')
    web = net.addHost('web', ip='10.0.0.2/24', mac='00:00:00:00:00:02')
    atk = net.addHost('atk', ip='10.0.0.3/24', mac='00:00:00:00:00:03')

    net.addLink(c1, s1)
    net.addLink(web, s1)
    net.addLink(atk, s1)

    info("*** Démarrage du réseau\n")
    net.build()
    c0.start()
    s1.start([c0])

    info("*** Démarrage d'un serveur HTTP sur web (port 80)\n")
    web.cmd('python3 -m http.server 80 &')
    time.sleep(1)

    if mode == "test":
        info("*** Exécution du test de connectivité (pingAll)\n")
        loss = net.pingAll()
        net.stop()
        sys.exit(0 if loss == 0 else 1)

    if mode == "--traffic":
        info("*** Génération de trafic légitime de fond (c1 -> web)\n")
        c1.cmd('while true; do curl -s http://10.0.0.2 > /dev/null; sleep 1; done &')

    CLI(net)
    net.stop()

if __name__ == '__main__':
    setLogLevel('info')
    arg = sys.argv[1] if len(sys.argv) > 1 else "cli"
    run_network(arg)
