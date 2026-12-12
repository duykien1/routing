####################################################
# DVrouter.py
# Name:
# HUID:
#####################################################

import json
from packet import Packet
from router import Router

UNREACHABLE = 16  # chi phi >= 16 xem nhu khong toi duoc


class DVrouter(Router):
    """Distance vector routing dung bang khoang cach theo tung cong."""

    def __init__(self, addr, heartbeat_time):
        Router.__init__(self, addr)  # Initialize base class - DO NOT REMOVE
        self.heartbeat_time = heartbeat_time
        self.last_time = 0
        # cong -> {"peer": dia chi dau ben kia, "weight": chi phi link}
        self.port_info = {}
        # cong -> vector ma router ben kia cong do quang ba gan nhat
        self.via = {}
        # dich -> (chi phi tot nhat, cong ra)
        self.best = {}

    # ---------- xu ly su kien ----------

    def handle_packet(self, port, packet):
        """Process incoming packet."""
        if packet.is_traceroute:
            choice = self.best.get(packet.dst_addr)
            if choice is not None:
                self.send(choice[1], packet)
            return

        if port not in self.port_info:
            return
        msg = json.loads(packet.content)
        offered = {dst: min(int(c), UNREACHABLE) for dst, c in msg["dv"].items()}
        if self.via.get(port) == offered:
            return  # khong co gi moi
        self.via[port] = offered
        if self._refresh():
            self._announce()

    def handle_new_link(self, port, endpoint, cost):
        """Handle new link."""
        self.port_info[port] = {"peer": endpoint, "weight": cost}
        self.via[port] = {}  # chua nghe gi tu cong nay
        self._refresh()
        self._announce()

    def handle_remove_link(self, port):
        """Handle removed link."""
        self.port_info.pop(port, None)
        self.via.pop(port, None)
        if self._refresh():
            self._announce()

    def handle_time(self, time_ms):
        """Handle current time."""
        if time_ms - self.last_time >= self.heartbeat_time:
            self.last_time = time_ms
            self._announce()

    # ---------- ham phu ----------

    def _refresh(self):
        """Tinh lai bang best tu bang via. Tra ve True neu co thay doi."""
        table = {}
        for port, info in self.port_info.items():
            offers = dict(self.via.get(port, {}))
            offers[info["peer"]] = 0  # dau ben kia cach chinh no 0
            for dst, far in offers.items():
                if dst == self.addr:
                    continue
                total = info["weight"] + far
                if total >= UNREACHABLE:
                    continue
                if dst not in table or total < table[dst][0]:
                    table[dst] = (total, port)
        changed = table != self.best
        self.best = table
        return changed

    def _announce(self):
        """Quang ba vector cua minh ra moi cong (poison reverse)."""
        for port, info in self.port_info.items():
            vector = {self.addr: 0}
            for dst, (cost, out) in self.best.items():
                vector[dst] = UNREACHABLE if out == port else cost
            body = json.dumps({"from": self.addr, "dv": vector})
            self.send(port, Packet(Packet.ROUTING, self.addr, info["peer"], body))

    def __repr__(self):
        """Representation for debugging in the network visualizer."""
        rows = [f"{d}: cost {c} via port {p}" for d, (c, p) in sorted(self.best.items())]
        return f"DVrouter {self.addr}\n" + "\n".join(rows)
