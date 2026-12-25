/* auto-generated from tests/fixtures/rules_baseline.policy - keep in sync */
#include <stdint.h>
const char oc_rules_text[] =
"# Ocasion baseline policy (v2) - embedded for the Microkit port\n"
"allow src appd      dst monitor   op PING\n"
"audit src *         dst *         op PING   note \"PINGs from other PDs are audited\"\n"
"allow src appd      dst policy    op POLICY_QUERY\n"
"allow src policy    dst appd      op POLICY_QUERY\n"
"allow src appd      dst vault     op PK_GET,KEM_ENCAP,KEM_DECAPS,SEAL,OPEN,SIGN,VERIFY\n"
"allow src vault     dst appd      op PK_GET,KEM_ENCAP,KEM_DECAPS,SEAL,OPEN,SIGN,VERIFY\n"
"deny   src *        dst vault     op *                note \"vault exposes nothing else; keys never exported\"\n"
"allow src netin     dst dataplane op FRAME_IN        len 14..1514 rate 200/s\n"
"allow src dataplane dst netin     op FRAME_OUT       len 14..1514 rate 200/s\n"
"allow src dataplane dst appd      op UDP_DELIVER     dstport 7777 len <=1400\n"
"allow src appd      dst dataplane op UDP_SEND        srcport 7777 len <=1400 rate 100/s\n"
"deny   src appd     dst netin     op *                note \"apps cannot inject raw frames\"\n"
"deny   src netin    dst appd      op *                note \"netin reaches apps only via dataplane\"\n"
"allow src appd      dst appd      op ECHO_REQ,ECHO_RSP\n"
;
const uint32_t oc_rules_text_len = sizeof(oc_rules_text) - 1;
