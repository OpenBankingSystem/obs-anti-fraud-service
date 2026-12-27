package ua.obs.antifraud.domain;

import static ua.obs.antifraud.domain.DomainFixtures.*;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import ua.obs.antifraud.domain.attempt.UserId;
import ua.obs.antifraud.domain.block.Block;
import ua.obs.antifraud.domain.block.BlockLookup;
import ua.obs.antifraud.domain.counterparty.CounterpartyFingerprint;
import ua.obs.antifraud.domain.counterparty.CounterpartyIdentifier;
import ua.obs.antifraud.domain.counterparty.IdentifierKind;
import ua.obs.antifraud.domain.payment.ClientId;
import ua.obs.antifraud.domain.payment.Money;
import ua.obs.antifraud.domain.payment.PaymentAssessmentRequest;
import ua.obs.antifraud.domain.payment.PaymentContext;
import ua.obs.antifraud.domain.payment.PaymentHistory;
import ua.obs.antifraud.domain.payment.PaymentId;
import ua.obs.antifraud.domain.payment.PaymentInstruction;
import ua.obs.antifraud.domain.payment.PaymentRiskPolicy;
import ua.obs.antifraud.domain.payment.PaymentSignalCode;
import ua.obs.antifraud.domain.policy.RiskDecision;

public final class PaymentFixtures {
    public static final String IBAN = "UA213223130000026007233566001";
    private PaymentFixtures() { }

    /** Defaults: lookback 180d, change window 72h, login window 12h, 5x amount after 5 payments, fan-out 5/20 per 24h, review 24h. */
    public static PaymentRiskPolicy policy(Set<PaymentSignalCode> shadow) {
        return new PaymentRiskPolicy(Duration.ofDays(180), Duration.ofHours(72), Duration.ofHours(12), 5, 5, Duration.ofHours(24), 5, 20,
                Duration.ofHours(24), shadow);
    }

    public static PaymentInstruction instruction(UserId submitter, long amountMinor) {
        return new PaymentInstruction(new ClientId(uuid7()), submitter, new PaymentId(uuid7()), 1, "a".repeat(64), NOW,
                new Money(amountMinor, "UAH"), "DOMESTIC", CounterpartyIdentifier.parse(IdentifierKind.ACCOUNT, IBAN, false),
                CounterpartyIdentifier.parse(IdentifierKind.TAX_ID, "14360570", false));
    }

    public static PaymentAssessmentRequest request(PaymentInstruction instruction) {
        return new PaymentAssessmentRequest(AUTH, new IdempotencyKey(uuid7().toString()), instruction);
    }

    public static CounterpartyFingerprint fingerprint(IdentifierKind kind, String text) {
        return new CounterpartyFingerprint(kind, Arrays.copyOf(text.getBytes(StandardCharsets.UTF_8), 32), "…" + text.substring(text.length() - 3));
    }

    public static PaymentContext context(PaymentInstruction instruction, PaymentHistory history, List<Block> blocks,
            Optional<Instant> lastChange, Optional<RiskDecision> login) {
        var parties = new BlockLookup(instruction.submitter(), null, Set.of(fingerprint(IdentifierKind.ACCOUNT, IBAN)));
        return new PaymentContext(instruction, NOW, history, parties, blocks, lastChange, login);
    }
}
