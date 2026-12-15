package NS8::LLNG::Functions;

# Custom functions for LemonLDAP::NG macros and rules (customFunctions).
# The Safe jail of LL::NG blocks unpack(), so binary LDAP attributes are
# converted here.

use strict;
use warnings;

our $VERSION = '0.1';

# Format a binary AD objectGUID as the uppercase GUID string that
# Nextcloud user_ldap stores, e.g. C3547E67-D909-4A8F-8BF0-41E7D12C8122.
# The first three fields are little endian. Any other value (for example
# an OpenLDAP entryUUID, already a string) is returned uppercase/as is.
sub guid2str {
    my ($bin) = @_;
    return undef unless defined $bin;
    return $bin unless length($bin) == 16;
    my ( $a, $b, $c, $d, $e ) = unpack( 'V v v n H12', $bin );
    return sprintf( '%08X-%04X-%04X-%04X-%s', $a, $b, $c, $d, uc $e );
}

1;
