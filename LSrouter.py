####################################################
# LSrouter.py
# Name:
# HUID:
#####################################################

import heapq
import json
from packet import Packet
from router import Router


class LSrouter(Router):
    """Link state routing: flood LSA co so thu tu, tinh duong bang Dijkstra."""

    def __init__(self, addr, heartbeat_time):
        Router.__init__(self, addr)  # Initialize base class - DO NOT REMOVE
        self.heartbeat_time = heartbeat_time
        self.last_time = 0
        # cong -> (dia chi dau ben kia, chi phi link)
        self.attached = {}
        # so thu tu cho LSA cua chinh minh
        self.seq = 0
        # co so du lieu link state: router goc -> (seq, {hang xom: chi phi})
        self.lsdb = {}
        # dich -> cong ra (ket qua Dijkstra)
        self.next_port = {}

    # ---------- xu ly su kien ----------

    def handle_packet(self, port, packet):
        """Process incoming packet."""
        if packet.is_traceroute:
            out = self.next_port.get(packet.dst_addr)
            if out is not None:
                self.send(out, packet)
            return

        lsa = json.loads(packet.content)
        origin, seq = lsa["origin"], lsa["seq"]
        if origin == self.addr:
            return  # LSA cua chinh minh quay ve
        known = self.lsdb.get(origin)
        if known is not None and seq <= known[0]:
            return  # LSA cu hoac trung, bo qua
        self.lsdb[origin] = (seq, lsa["links"])
        self._dijkstra()
        self._flood(packet.content, skip=port)  # chuyen tiep cho cac cong con lai

    def handle_new_link(self, port, endpoint, cost):
        """Handle new link."""
        self.attached[port] = (endpoint, cost)
        self._originate()
        # gui cho hang xom moi toan bo LSA minh dang biet, moi LSA mot packet
        for origin, (seq, links) in self.lsdb.items():
            if origin != self.addr:
                self._send_lsa(port, self._pack(origin, seq, links))

    def handle_remove_link(self, port):
        """Handle removed link."""
        if port in self.attached:
            del self.attached[port]
            self._originate()

    def handle_time(self, time_ms):
        """Handle current time."""
        if time_ms - self.last_time >= self.heartbeat_time:
            self.last_time = time_ms
            self._originate()  # lam moi LSA dinh ky

    # ---------- ham phu ----------

    @staticmethod
    def _pack(origin, seq, links):
        return json.dumps({"origin": origin, "seq": seq, "links": links})

    def _send_lsa(self, port, text):
        peer = self.attached[port][0]
        self.send(port, Packet(Packet.ROUTING, self.addr, peer, text))

    def _flood(self, text, skip=None):
        for port in list(self.attached):
            if port != skip:
                self._send_lsa(port, text)

    def _originate(self):
        """Tao LSA moi cho chinh minh (tang seq), luu lai, flood va tinh lai."""
        self.seq += 1
        links = {peer: cost for peer, cost in self.attached.values()}
        self.lsdb[self.addr] = (self.seq, links)
        self._flood(self._pack(self.addr, self.seq, links))
        self._dijkstra()

    def _dijkstra(self):
        """Tim duong ngan nhat tu minh toi moi nut, nho cong ra dau tien."""
        graph = {o: links for o, (_, links) in self.lsdb.items()}

        def usable(u, v):
            # canh u-v chi dung khi v la client (khong co LSA)
            # hoac v cung bao cao canh nguoc lai ve u
            return v not in graph or u in graph[v]

        dist = {self.addr: 0}
        first = {}
        for port, (peer, cost) in self.attached.items():
            if peer not in dist or cost < dist[peer]:
                dist[peer] = cost
                first[peer] = port

        heap = [(d, n) for n, d in dist.items() if n != self.addr]
        heapq.heapify(heap)
        done = {self.addr}
        while heap:
            d, u = heapq.heappop(heap)
            if u in done or d > dist[u]:
                continue
            done.add(u)
            for v, w in graph.get(u, {}).items():
                if v in done or not usable(u, v):
                    continue
                nd = d + w
                if v not in dist or nd < dist[v]:
                    dist[v] = nd
                    first[v] = first[u]
                    heapq.heappush(heap, (nd, v))

        self.next_port = first

    def __repr__(self):
        """Representation for debugging in the network visualizer."""
        rows = [f"{d} -> port {p}" for d, p in sorted(self.next_port.items())]
        return f"LSrouter {self.addr} (seq {self.seq})\n" + "\n".join(rows)
