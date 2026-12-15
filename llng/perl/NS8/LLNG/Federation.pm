package NS8::LLNG::Federation;

# LemonLDAP::NG portal plugin: just-in-time provisioning of federated
# accounts in the NS8 user domain (Active Directory).
#
# When a user logs in through an external OpenID Connect provider (for
# example Microsoft Entra ID) the user database is still the AD domain.
# Before LL::NG reads the user from AD, this plugin finds the account
# by the federated account marker
#
#   employeeType   = <OP configuration key>   (IdP alias)
#   employeeNumber = <immutable id claim>     (Entra "oid")
#
# and creates it at the first login. The login then continues with the
# sAMAccountName of that account, so applications get the same claims
# as for native accounts.
#
# Parameters (customPluginsParams):
#   ns8FedLdapUrl       LDAP URL with write access, e.g. ldaps://10.110.128.2
#   ns8FedBindDN        account allowed to create users
#   ns8FedBindPassword  its password
#   ns8FedUsersDN       container of new accounts, e.g. CN=Users,DC=...
#   ns8FedUpnSuffix     AD realm for userPrincipalName, e.g. ad.example.org
#   ns8FedIdClaim       claim with the immutable user id (default: oid)
#   ns8FedNameClaim     claim with the user name (default: preferred_username)

use strict;
use Mouse;
use Net::LDAP;
use Net::LDAP::Util qw(escape_filter_value escape_dn_value);
use Encode qw(encode);
use Lemonldap::NG::Portal::Main::Constants qw(
  PE_OK
  PE_ERROR
  PE_LDAPCONNECTFAILED
  PE_LDAPERROR
  PE_USERNOTFOUND
);

our $VERSION = '0.1';

extends 'Lemonldap::NG::Portal::Main::Plugin';

# The ID token is not validated yet when this hook runs: keep its claims
# only, act in getUser, after the OIDC module has validated it.
use constant hook      => { oidcGotIDToken => 'keepClaims' };
use constant aroundSub => { getUser        => 'federatedGetUser' };

sub param {
    my ( $self, $name, $default ) = @_;
    my $v = ( $self->conf->{customPluginsParams} || {} )->{$name};
    return ( defined $v and $v ne '' ) ? $v : $default;
}

sub keepClaims {
    my ( $self, $req, $op, $payload ) = @_;
    $req->data->{ns8FedOP}     = $op;
    $req->data->{ns8FedClaims} = {%$payload};
    return PE_OK;
}

sub federatedGetUser {
    my ( $self, $sub, $req, %args ) = @_;

    my $op     = $req->data->{ns8FedOP};
    my $claims = $req->data->{ns8FedClaims};

    # Not an external OIDC login in this request: nothing to do
    return $sub->( $req, %args ) unless ( $op and $claims );

    my $id = $claims->{ $self->param( 'ns8FedIdClaim', 'oid' ) };
    unless ($id) {
        $self->logger->error("Federation: no immutable id claim from $op");
        return PE_ERROR;
    }

    my $ldap = Net::LDAP->new( $self->param('ns8FedLdapUrl'),
        timeout => 10, verify => 'none' );
    unless ($ldap) {
        $self->logger->error("Federation: LDAP connection failed: $@");
        return PE_LDAPCONNECTFAILED;
    }
    my $m = $ldap->bind( $self->param('ns8FedBindDN'),
        password => $self->param('ns8FedBindPassword') );
    if ( $m->code ) {
        $self->logger->error( "Federation: LDAP bind failed: " . $m->error );
        return PE_LDAPERROR;
    }

    my $sam = eval { $self->findOrCreate( $ldap, $op, $id, $claims ) };
    my $err = $@;
    $ldap->unbind;
    if ( $err or !$sam ) {
        $self->logger->error( "Federation: " . ( $err || 'no account' ) );
        return PE_USERNOTFOUND;
    }

    $self->userLogger->notice("Federation: $op user $id is AD account $sam");
    $req->user($sam);
    return $sub->( $req, %args );
}

sub findOrCreate {
    my ( $self, $ldap, $op, $id, $claims ) = @_;
    my $base = $self->conf->{ldapBase};

    # 1. Account already linked to this federated user
    my $m = $ldap->search(
        base   => $base,
        scope  => 'sub',
        filter => sprintf(
            '(&(objectClass=user)(employeeType=%s)(employeeNumber=%s))',
            escape_filter_value($op), escape_filter_value($id)
        ),
        attrs => ['sAMAccountName'],
    );
    die "marker search failed: " . $m->error . "\n" if $m->code;
    die "more than one account carries the marker of $op/$id\n"
      if $m->count > 1;
    return $m->entry(0)->get_value('sAMAccountName') if $m->count == 1;

    # 2. New account: its name comes from the user name claim
    #    (Entra UPN: e.u1@contoso.com -> e.u1)
    my $name = $claims->{ $self->param( 'ns8FedNameClaim',
            'preferred_username' ) } || '';
    ( my $sam = lc $name ) =~ s/@.*$//;
    $sam =~ s/[^a-z0-9._-]//g;
    $sam = substr( $sam, 0, 20 );
    die "cannot derive an account name from '$name'\n" unless $sam =~ /\w/;

    # The name may belong to a native account, or to the account of
    # another federated user: never take it over
    $m = $ldap->search(
        base   => $base,
        scope  => 'sub',
        filter => sprintf( '(sAMAccountName=%s)', escape_filter_value($sam) ),
        attrs  => [ 'employeeType', 'employeeNumber' ],
    );
    die "account search failed: " . $m->error . "\n" if $m->code;
    die "account $sam exists without the marker of $op/$id\n" if $m->count;

    my $given = $claims->{given_name};
    my $family = $claims->{family_name};
    my $display = $claims->{name} || $name;
    unless ( $given or $family ) {
        ( $given, $family ) = split /\s+/, $display, 2;
    }

    # Random password: the account is used through federation only
    my $password = join '',
      map { ( 'a' .. 'z', 'A' .. 'Z', 0 .. 9 )[ rand 62 ] } 1 .. 24;
    $password .= '!9a';

    my $dn = sprintf( 'CN=%s,%s', escape_dn_value($sam),
        $self->param('ns8FedUsersDN') );
    my @attrs = (
        objectClass => [qw(top person organizationalPerson user)],
        cn                 => $sam,
        sAMAccountName     => $sam,
        userPrincipalName  => $sam . '@' . $self->param('ns8FedUpnSuffix'),
        displayName        => $display,
        employeeType       => $op,
        employeeNumber     => $id,
        unicodePwd         => encode( 'UTF-16LE', qq{"$password"} ),
        userAccountControl => 512,
    );
    push @attrs, givenName => $given  if $given;
    push @attrs, sn        => $family if $family;

    $m = $ldap->add( $dn, attrs => \@attrs );
    die "cannot create $dn: " . $m->error . "\n" if $m->code;
    $self->userLogger->notice("Federation: created AD account $sam for $op/$id");
    return $sam;
}

1;
