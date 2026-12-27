package ua.obs.antifraud.domain.network;

import static org.assertj.core.api.Assertions.*;

import java.util.List;
import org.junit.jupiter.api.Test;
import ua.obs.antifraud.domain.InvalidValue;

class IpAddressTest {
    @Test void matchesCidrBoundariesForEachFamilyAndRejectsNonCanonicalNetworks() {
        var ipv4 = IpNetwork.parse("198.51.100.0/24");
        assertThat(ipv4.contains(IpAddress.parse("198.51.100.0"))).isTrue();
        assertThat(ipv4.contains(IpAddress.parse("198.51.100.255"))).isTrue();
        assertThat(ipv4.contains(IpAddress.parse("198.51.101.0"))).isFalse();
        assertThat(ipv4.contains(IpAddress.parse("2001:db8::1"))).isFalse();
        assertThat(IpNetwork.parse("0.0.0.0/0").contains(IpAddress.parse("1.2.3.4"))).isTrue();
        assertThat(IpNetwork.parse("::/0").contains(IpAddress.parse("2001:db8::1"))).isTrue();
        assertThat(IpNetwork.parse("2001:db8::1/128").contains(IpAddress.parse("2001:db8::2"))).isFalse();
        for (String invalid : List.of("198.51.100.1/24", "198.51.100.0/33", "::/129", "localhost/8", "::", "::/-1", "::/01"))
            assertThatThrownBy(() -> IpNetwork.parse(invalid)).isInstanceOf(InvalidValue.class);
    }

    @Test void parsesOnlyLiteralAddressesAndPrintsThemLikePostgres() {
        assertThat(IpAddress.parse("2001:0DB8:0000:0000:0000:0000:0000:0001")).hasToString("2001:db8::1").isEqualTo(IpAddress.parse("2001:db8::1"));
        assertThat(IpAddress.parse("2001:db8:0:1:0:0:0:1")).hasToString("2001:db8:0:1::1");
        assertThat(IpAddress.parse("2001:db8:0:0:1:0:0:1")).hasToString("2001:db8::1:0:0:1");
        assertThat(IpAddress.parse("1:0:2:3:4:5:6:7")).hasToString("1:0:2:3:4:5:6:7");
        assertThat(IpAddress.parse("::")).hasToString("::");
        assertThat(IpAddress.parse("::1")).hasToString("::1");
        assertThat(IpAddress.parse("fe80::")).hasToString("fe80::");
        assertThat(IpAddress.parse("0.10.200.255")).hasToString("0.10.200.255");
        for (String invalid : List.of("", "localhost", "127.1", "01.2.3.4", "256.1.1.1", "1.2.3.4:80", "1.2.3.4, 5.6.7.8",
                "fe80::1%eth0", "[::1]", "::ffff:198.51.100.1", "::ffff:c633:6401", "garbage::", "1:2:3:4:5:6:7:8:9", ":::"))
            assertThatThrownBy(() -> IpAddress.parse(invalid)).as(invalid).isInstanceOf(InvalidValue.class);
    }

    @Test void countsIpv4PerAddressAndIpv6PerSlash64() {
        assertThat(IpAddress.parse("198.51.100.7").velocityNetwork()).hasToString("198.51.100.7/32");
        var rotated = IpAddress.parse("2001:db8:1:2:aaaa:bbbb:cccc:dddd").velocityNetwork();
        assertThat(rotated).hasToString("2001:db8:1:2::/64").isEqualTo(IpAddress.parse("2001:db8:1:2::1").velocityNetwork());
        assertThat(rotated).isNotEqualTo(IpAddress.parse("2001:db8:1:3::1").velocityNetwork());
    }

    @Test void onlyUnicastAddressesCanOriginateClientConnections() {
        for (String source : List.of("10.0.0.1", "127.0.0.1", "223.255.255.255", "240.0.0.1", "::1", "fe80::1", "2001:db8::1"))
            assertThat(IpAddress.parse(source).canOriginateConnections()).as(source).isTrue();
        for (String impossible : List.of("0.0.0.0", "255.255.255.255", "224.0.0.1", "239.255.255.255", "::", "ff02::1"))
            assertThat(IpAddress.parse(impossible).canOriginateConnections()).as(impossible).isFalse();
    }
}
