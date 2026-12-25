Feature: Ocasion baseline policy enforcement (deny-by-default)

  Scenario: apps cannot inject raw frames directly
    Given the baseline ruleset
    When appd sends FRAME_IN to netin with len 100
    Then the verdict is DENY

  Scenario: vault exposes only the approved crypto ops
    Given the baseline ruleset
    When appd sends KEM_ENCAP to vault with len 0
    Then the verdict is ALLOW
    When appd sends op 99 to vault with len 10
    Then the verdict is DENY

  Scenario: frame length bound is enforced
    Given the baseline ruleset
    When netin sends FRAME_IN to dataplane with len 1000
    Then the verdict is ALLOW
    When netin sends FRAME_IN to dataplane with len 2000
    Then the verdict is DENY_NOPOLICY

  Scenario: udp delivery is filtered by destination port
    Given the baseline ruleset
    When dataplane sends UDP_DELIVER to appd with len 50 dstport 7777
    Then the verdict is ALLOW
    When dataplane sends UDP_DELIVER to appd with len 50 dstport 8080
    Then the verdict is DENY_NOPOLICY

  Scenario: rate limits block floods
    Given the baseline ruleset
    Then a burst of 240 from netin to dataplane op FRAME_IN gets at least 39 DENY_RATE

  Scenario: every sim fixture frame is structurally valid
    Given the baseline ruleset
    Then sim frame 0 parses with dport 7777
    Then sim frame 1 parses with dport 22
    Then sim frame 2 parses with dport 7777
    Then sim frame 3 parses with dport 9999

  Scenario: vault shared secrets stay trapped (roundtrip)
    Given the baseline ruleset
    Then vault roundtrip works
