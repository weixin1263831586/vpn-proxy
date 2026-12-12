"""Shared signed routing-policy envelope, independent of OS and transport."""
import base64
import binascii
import hashlib
import json
import re

SCHEMA = 1
PROFILE_LIMIT = 65536
BUNDLE_LIMIT = 100000
MAX_VERSION = (1 << 63) - 1


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _decode(value, limit):
    if not isinstance(value, str) or len(value) > ((limit + 2) // 3) * 4:
        raise ValueError("Invalid policy encoding or size")
    try:
        data = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as error:
        raise ValueError("Invalid policy encoding") from error
    if len(data) > limit or base64.b64encode(data).decode("ascii") != value:
        raise ValueError("Invalid policy encoding or size")
    return data


def geo_manifest(value):
    if value is None:
        return None
    if not isinstance(value, dict) or set(value) != {"revision", "assets"}:
        raise ValueError("Invalid Geo manifest")
    revision, assets = value["revision"], value["assets"]
    if not isinstance(revision, str) or not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise ValueError("Geo revision must be an immutable upstream commit")
    if (not isinstance(assets, dict) or set(assets) != {"geoip.dat", "geosite.dat"}
            or any(not isinstance(v, str) or not re.fullmatch(r"[0-9a-f]{64}", v) for v in assets.values())):
        raise ValueError("Invalid Geo asset digests")
    return value


def private_key(pem):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key = load_pem_private_key(pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("An Ed25519 private key is required")
    return key


def public_key(pem):
    from cryptography.hazmat.primitives.serialization import load_pem_public_key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    key = load_pem_public_key(pem)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("An Ed25519 public key is required")
    return key


def check_signature(key, signature, message):
    from cryptography.exceptions import InvalidSignature
    try:
        key.verify(signature, message)
    except InvalidSignature as error:
        raise ValueError("Invalid signature") from error


def version_number(value):
    return type(value) is int and 1 <= value <= MAX_VERSION


def delegation_fields(cert):
    if not isinstance(cert, dict) or set(cert) != {"epoch", "first", "last", "public", "signature"}:
        raise ValueError("Invalid release key delegation")
    if not all(version_number(cert[k]) for k in ("epoch", "first", "last")) or cert["first"] > cert["last"]:
        raise ValueError("Invalid release key validity range")
    key = public_key(_decode(cert["public"], 512))
    signature = _decode(cert["signature"], 64)
    if len(signature) != 64:
        raise ValueError("Invalid delegation signature")
    return key, signature, b"rk-vpn-release-key-v1\0" + canonical({k: v for k, v in cert.items() if k != "signature"})


def delegate(root_private, release_public, epoch, first, last):
    cert = {"epoch": epoch, "first": first, "last": last,
            "public": base64.b64encode(release_public).decode("ascii")}
    cert["signature"] = base64.b64encode(private_key(root_private).sign(
        b"rk-vpn-release-key-v1\0" + canonical(cert))).decode("ascii")
    delegation_fields(cert)
    return cert


def fields(bundle):
    base = {"schema", "version", "sha256", "profile", "signature"}
    if not isinstance(bundle, dict) or type(bundle.get("schema")) is not int:
        raise ValueError("Invalid policy envelope")
    if bundle["schema"] == 1 and set(bundle) == base:
        pass
    elif bundle["schema"] == 2 and set(bundle) == base | {"geo", "delegation"}:
        geo_manifest(bundle["geo"])
        # Structural validation without requiring crypto in unsigned firewall paths.
        cert = bundle["delegation"]
        if cert is not None and (not isinstance(cert, dict) or set(cert) != {"epoch", "first", "last", "public", "signature"}):
            raise ValueError("Invalid delegation envelope")
    else:
        raise ValueError("Unsupported policy schema")
    version = bundle["version"]
    if type(version) is not int or not 1 <= version <= MAX_VERSION:
        raise ValueError("Invalid policy version")
    digest = bundle["sha256"]
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("Invalid policy digest")
    profile = _decode(bundle["profile"], PROFILE_LIMIT)
    if hashlib.sha256(profile).hexdigest() != digest:
        raise ValueError("Policy digest mismatch")
    signature = _decode(bundle["signature"], 64)
    if len(signature) != 64:
        raise ValueError("Invalid Ed25519 signature size")
    message = canonical({key: value for key, value in bundle.items() if key != "signature"})
    return version, profile, signature, message


def sign(profile, version, private_pem, *, geo=None, delegation=None):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = load_pem_private_key(private_pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("An Ed25519 signing key is required")
    if not isinstance(profile, bytes) or len(profile) > PROFILE_LIMIT:
        raise ValueError("Policy profile too large")
    if type(version) is not int or not 1 <= version <= MAX_VERSION:
        raise ValueError("Invalid policy version")
    envelope = {"schema": SCHEMA, "version": version,
                "sha256": hashlib.sha256(profile).hexdigest(),
                "profile": base64.b64encode(profile).decode("ascii")}
    if geo is not None or delegation is not None:
        envelope.update(schema=2, geo=geo_manifest(geo), delegation=delegation)
        if delegation is not None:
            delegation_fields(delegation)
            if not delegation["first"] <= version <= delegation["last"]:
                raise ValueError("Release key version range exhausted")
    envelope["signature"] = base64.b64encode(key.sign(canonical(envelope))).decode("ascii")
    return envelope


def verify(bundle, public_pem, previous=None):
    version, profile, signature, message = fields(bundle)
    root = public_key(public_pem)
    cert = bundle.get("delegation")
    key = root
    if cert is not None:
        key, proof, signed = delegation_fields(cert)
        check_signature(root, proof, signed)
        if not cert["first"] <= version <= cert["last"]:
            raise ValueError("Release key not authorized for this version")
    check_signature(key, signature, message)
    if previous is not None:
        old_version, _ = verify(previous, public_pem)
        old_cert = previous.get("delegation")
        old_epoch = old_cert["epoch"] if old_cert else 0
        epoch = cert["epoch"] if cert else 0
        if (version < old_version or (version == old_version and bundle != previous)
                or bundle["schema"] < previous["schema"] or epoch < old_epoch
                or (epoch == old_epoch and cert != old_cert)):
            raise ValueError("Policy rollback, key rollback or version conflict")
    return version, profile


def parse(data):
    if len(data) > BUNDLE_LIMIT:
        raise ValueError("Policy envelope too large")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate policy key")
            result[key] = value
        return result
    bundle = json.loads(data, object_pairs_hook=unique)
    fields(bundle)
    return bundle


RECEIPT_LIMIT = 4096
RECEIPT_EVIDENCE = "owned-child-listener-observed"


def release_digest(bundle):
    return hashlib.sha256(canonical(bundle)).hexdigest()


def identity_id(key):
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    return hashlib.sha256(key.public_bytes(Encoding.Raw, PublicFormat.Raw)).hexdigest()


def receipt_fields(value):
    expected = {"schema", "client_id", "sequence", "version", "release", "observed_at", "evidence", "signature"}
    if not isinstance(value, dict) or set(value) != expected or type(value["schema"]) is not int or value["schema"] != 1:
        raise ValueError("Invalid receipt envelope")
    for name in ("client_id", "release"):
        if not isinstance(value[name], str) or not re.fullmatch(r"[0-9a-f]{64}", value[name]):
            raise ValueError("Invalid receipt digest")
    if not all(version_number(value[name]) for name in ("sequence", "version", "observed_at")):
        raise ValueError("Invalid receipt counter or timestamp")
    if value["evidence"] != RECEIPT_EVIDENCE:
        raise ValueError("Unsupported evidence")
    signature = _decode(value["signature"], 64)
    if len(signature) != 64:
        raise ValueError("Invalid receipt signature")
    return signature, b"rk-vpn-client-receipt-v1\0" + canonical({k: v for k, v in value.items() if k != "signature"})


def sign_receipt(bundle, private_pem, sequence, now):
    fields(bundle)
    key = private_key(private_pem)
    value = {"schema": 1, "client_id": identity_id(key.public_key()), "sequence": sequence,
             "version": bundle["version"], "release": release_digest(bundle),
             "observed_at": now, "evidence": RECEIPT_EVIDENCE}
    value["signature"] = base64.b64encode(key.sign(
        b"rk-vpn-client-receipt-v1\0" + canonical(value))).decode("ascii")
    receipt_fields(value)
    return value


def verify_receipt(value, public_pem):
    signature, message = receipt_fields(value)
    key = public_key(public_pem)
    if identity_id(key) != value["client_id"]:
        raise ValueError("Client identity mismatch")
    check_signature(key, signature, message)
    return value


def registered_identities(config):
    identities = config.get("client_identities", {})
    if not isinstance(identities, dict) or len(identities) > 256:
        raise ValueError("Invalid client identity registry")
    result = {}
    for client_id, encoded in identities.items():
        pem = _decode(encoded, 512)
        if identity_id(public_key(pem)) != client_id:
            raise ValueError("Registered identity fingerprint mismatch")
        result[client_id] = pem
    return result
