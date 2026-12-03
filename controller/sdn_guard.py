from pox.core import core
import pox.openflow.libopenflow_01 as of
from pox.forwarding.l2_learning import LearningSwitch

log = core.getLogger()

class SDNGuard(object):
    def __init__(self):
        core.openflow.addListeners(self)

    def _handle_ConnectionUp(self, event):
        log.info("Switch connecté : %s", event.dpid)
        LearningSwitch(event.connection, False)

def launch():
    core.registerNew(SDNGuard)
