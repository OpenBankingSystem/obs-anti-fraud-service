package ua.obs.antifraud.domain.policy;

import java.time.Instant;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.network.IpNetwork;

/**
 * What the history must count for one attempt. Ceilings bound the work an attacker can force per request:
 * once a count reaches its denial threshold, more precision cannot change the decision.
 */
public record VelocityQuery(UserId user, IpNetwork network, Instant since, int userCeiling, int networkCeiling) { }
