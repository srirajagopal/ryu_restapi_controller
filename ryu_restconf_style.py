from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.app.wsgi import WSGIApplication, ControllerBase, route
from webob import Response as WebobResponse
from ryu.lib.packet import packet, ethernet
import json

rest_instance_name = "restconf_style_app"


class RestconfStyleRyu(app_manager.RyuApp):

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _CONTEXTS = {"wsgi": WSGIApplication}

    def __init__(self, *args, **kwargs):
        super(RestconfStyleRyu, self).__init__(*args, **kwargs)

        self.datapaths = {}
        self.flows = []
        self.mac_to_port = {}

        wsgi = kwargs["wsgi"]
        wsgi.register(RestconfController, {rest_instance_name: self})

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):

        datapath = ev.msg.datapath
        self.datapaths[datapath.id] = datapath

        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto

        # Table-miss rule: send unknown packets to controller
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(
            ofproto.OFPP_CONTROLLER,
            ofproto.OFPCML_NO_BUFFER
        )]

        self.add_flow(datapath, 0, match, actions)

    def add_flow(self, datapath, priority, match, actions):

        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto

        inst = [parser.OFPInstructionActions(
            ofproto.OFPIT_APPLY_ACTIONS,
            actions
        )]

        mod = parser.OFPFlowMod(
            datapath=datapath,
            priority=priority,
            match=match,
            instructions=inst
        )

        datapath.send_msg(mod)

    def delete_flow(self, datapath, priority, match):

        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto

        mod = parser.OFPFlowMod(
            datapath=datapath,
            command=ofproto.OFPFC_DELETE,
            out_port=ofproto.OFPP_ANY,
            out_group=ofproto.OFPG_ANY,
            priority=priority,
            match=match
        )

        datapath.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def packet_in_handler(self, ev):

        msg = ev.msg
        datapath = msg.datapath
        parser = datapath.ofproto_parser
        ofproto = datapath.ofproto
        dpid = datapath.id
        in_port = msg.match["in_port"]

        self.mac_to_port.setdefault(dpid, {})

        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocol(ethernet.ethernet)

        if eth is None:
            return

        dst = eth.dst
        src = eth.src

        # Ignore LLDP packets
        if eth.ethertype == 0x88cc:
            return

        # Learn the source MAC -> ingress port mapping
        self.mac_to_port[dpid][src] = in_port

        # Decide where to send the packet
        if dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst]
        else:
            out_port = ofproto.OFPP_FLOOD

        actions = [parser.OFPActionOutput(out_port)]

        # Install learned forwarding rule for known destinations
        if out_port != ofproto.OFPP_FLOOD:
            match = parser.OFPMatch(
                in_port=in_port,
                eth_src=src,
                eth_dst=dst
            )

            self.add_flow(datapath, 1, match, actions)

        out = parser.OFPPacketOut(
            datapath=datapath,
            buffer_id=ofproto.OFP_NO_BUFFER,
            in_port=in_port,
            actions=actions,
            data=msg.data
        )

        datapath.send_msg(out)

    def add_drop_flow(self, dpid, src_ip, flow_id):

        if dpid not in self.datapaths:
            raise ValueError("Switch not connected")

        datapath = self.datapaths[dpid]
        parser = datapath.ofproto_parser

        match = parser.OFPMatch(
            eth_type=0x0800,
            ipv4_src=src_ip
        )

        # Empty action list = drop
        actions = []

        self.add_flow(datapath, 100, match, actions)

        flow = {
            "id": flow_id,
            "dpid": dpid,
            "match": {"ipv4_src": src_ip},
            "priority": 100,
            "action": "drop"
        }

        self.flows.append(flow)
        return flow

    def remove_drop_flow(self, flow_id):

        flow = next((f for f in self.flows if f["id"] == flow_id), None)

        if flow is None:
            raise ValueError(f"Flow {flow_id} not found")

        dpid = flow["dpid"]
        src_ip = flow["match"]["ipv4_src"]

        if dpid not in self.datapaths:
            raise ValueError("Switch not connected")

        datapath = self.datapaths[dpid]
        parser = datapath.ofproto_parser

        match = parser.OFPMatch(
            eth_type=0x0800,
            ipv4_src=src_ip
        )

        self.delete_flow(datapath, 100, match)

        self.flows = [f for f in self.flows if f["id"] != flow_id]

        return {"deleted": flow_id}


class RestconfController(ControllerBase):

    def __init__(self, req, link, data, **config):
        super(RestconfController, self).__init__(req, link, data, **config)
        self.app = data[rest_instance_name]

    @route("flows", "/restconf/data/flows", methods=["GET"])
    def list_flows(self, req, **kwargs):

        body = json.dumps({"flows": self.app.flows}, indent=2)

        return WebobResponse(
            content_type="application/json",
            charset="utf-8",
            text=body
        )

    @route("flows", "/restconf/data/flows", methods=["POST"])
    def create_flow(self, req, **kwargs):

        payload = req.json

        dpid = int(payload["dpid"])
        src_ip = payload["match"]["ipv4_src"]
        flow_id = payload["id"]

        flow = self.app.add_drop_flow(dpid, src_ip, flow_id)

        return WebobResponse(
            content_type="application/json",
            charset="utf-8",
            text=json.dumps(flow, indent=2),
            status=201
        )

    @route("flows", "/restconf/data/flows", methods=["DELETE"])
    def delete_flow(self, req, **kwargs):

        payload = req.json
        flow_id = payload["id"]

        result = self.app.remove_drop_flow(flow_id)

        return WebobResponse(
            content_type="application/json",
            charset="utf-8",
            text=json.dumps(result, indent=2)
        )
