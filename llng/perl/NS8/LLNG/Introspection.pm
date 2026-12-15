package NS8::LLNG::Introspection;

# LemonLDAP::NG portal plugin: token introspection rules for NS8 mail.
#
# - A token is active only for an introspecting client listed in its
#   audience (like Keycloak 26): Dovecot accepts the tokens issued for
#   mail clients, which carry "dovecot" as additional audience, and
#   refuses tokens issued for other applications.
# - The answer carries preferred_username (the "username" macro, the
#   lowercase LDAP user name), for the Dovecot username_attribute.

use strict;
use Mouse;
use JSON;
use Lemonldap::NG::Portal::Main::Constants qw(PE_OK);

our $VERSION = '0.1';

extends 'Lemonldap::NG::Portal::Main::Plugin';

use constant hook =>
  { oidcGenerateIntrospectionResponse => 'checkIntrospection' };

sub checkIntrospection {
    my ( $self, $req, $response, $rp, $tokenData ) = @_;
    return PE_OK unless $response->{active};

    my $caller =
      $self->conf->{oidcRPMetaDataOptions}->{$rp}
      ->{oidcRPMetaDataOptionsClientID} // '';
    my $aud = $response->{aud};
    my @aud = ref $aud eq 'ARRAY' ? @$aud : ( $aud // () );

    unless ( grep { $_ eq $caller } @aud ) {
        $self->userLogger->warn( "Introspection: client $caller is not in "
              . "the audience (@aud) of a token of "
              . ( $response->{client_id} // '?' ) );
        %$response = ( active => JSON::false );
        return PE_OK;
    }

    if ( my $sid = $tokenData->{user_session_id} ) {
        my $session = $self->p->getApacheSession($sid);
        $response->{preferred_username} = $session->data->{username}
          if $session and $session->data->{username};
    }
    return PE_OK;
}

1;
