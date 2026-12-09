#!/usr/bin/env python3
"""Shared event definitions for the Ryu controller and monitor."""

from ryu.controller import event


class EventFlowSnapshot(event.EventBase):
    """An on-time, assembled OpenFlow flow-stats reply from MonitoringApp."""

    def __init__(self, poll_id, datapath, stats, requested_at, observed_at):
        super(EventFlowSnapshot, self).__init__()
        self.poll_id = poll_id
        self.datapath = datapath
        self.dpid = datapath.id
        self.stats = stats
        self.requested_at = requested_at
        self.observed_at = observed_at
