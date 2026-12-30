// Deterministic parser checks. No WebView, OS data or live collection.
'use strict';
const assert=require('node:assert/strict');
const q=require('../desktop/ui/filter.js');
const sample={
 category:'network',group:'network',event:'etw_tcp_connect',actor:{birth:'seq:12',parent_pid:60},
 src:q.endpoint('[::1]:12480'),dst:q.endpoint('203.0.113.2:443'),pid:70,seq:22,
 protocol:'TCP',name:'Test Agent.exe',search:'test agent.exe 70 203.0.113.2',
 raw:{path:'C:\\Test Folder\\value.txt',status:0},rules:['ST-001','ST-007'],
 dispositions:['suppressed','active'],score:80,techniques:['T1059']
};
assert.deepEqual(sample.src,{ip:'::1',port:12480});
for(const expression of [
 'pid == 70 && (tcp || dns)','tcp.port == 443','!udp && !dns','(tcp)',
 'ip.addr == "::1"','port != 88','operation == etw_tcp_connect',
 'process.name contains "test agent"','Test Agent','path == '+q.quote(sample.raw.path),
 'score >= 70 && severity == high','rule == ST-001 && disposition == active',
 'birth == "seq:12" AND (ppid < 70 OR network)','not udp && status == 0',
 'tcp.srcport == 12480','tcp.dstport == 443','rule.id != ST-003',
])assert.ok(q.compile(expression)(sample),expression);
for(const expression of ['pid == 7','udp.srcport == 12480','!tcp','rule != ST-007',
 'dns.name != nowhere','ip.addr != ::1','port != 443','process && tcp','score < 79',
 'network && file || udp','ppid > 70 || pid > 100 && tcp'])assert.ok(!q.compile(expression)(sample),expression);
assert.ok(q.compile('dns && dns.type == AAAA')({...sample,query:'localhost',raw:{qtype:28}}));
for(const expression of ['pid=70','pid == -1','constructor == 4','(tcp && (udp)','tcp ||',
 'ip === 1','process.name > 123','pid contains 4','path == "broken','x '.repeat(750),
 '!'.repeat(20)+'file','udp && '.repeat(100)+'dns','pid == 99999999999999999','dns.type == BAD',
])assert.throws(()=>q.compile(expression),Error,expression);
console.log('PASS display filter grammar, precedence, quoting, IPv6, aliases, multi-value exclusion, depth and token limits');
