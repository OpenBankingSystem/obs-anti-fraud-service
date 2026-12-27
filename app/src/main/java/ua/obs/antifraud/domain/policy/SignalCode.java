package ua.obs.antifraud.domain.policy;

/** Identifies a rule and what it detected, with the caller-visible reason it maps to when it denies. */
public enum SignalCode {
    /** The client address is inside an operator-blocked network. */
    BLOCKED_NETWORK(ReasonCode.NETWORK_POLICY_DENIED),
    /** An operator placed an active block on the customer or the client network. */
    OPERATOR_BLOCK(ReasonCode.RISK_CONTROL_DENIED),
    /** Too many recent attempts for one customer, from any network. */
    USER_VELOCITY(ReasonCode.AUTHENTICATION_VELOCITY_DENIED),
    /** Too many recent attempts from one network, for any customers. */
    NETWORK_VELOCITY(ReasonCode.AUTHENTICATION_VELOCITY_DENIED),
    /** Too many distinct customers passing the password check from one network: credential stuffing. */
    NETWORK_ACCOUNT_FAN_OUT(ReasonCode.AUTHENTICATION_VELOCITY_DENIED);

    private final ReasonCode denial;

    SignalCode(ReasonCode denial) {
        this.denial = denial;
    }

    public ReasonCode denial() {
        return denial;
    }
}
