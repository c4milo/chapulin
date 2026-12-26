//! The readers of a certificate's fields in the Zig API (docs/decisions.md 259): the fields of one
//! certificate as slices of the DER the caller passed, and the lists inside them one item a call.
//! The nineteen C calls x509_fields.h declares do the work, in an object built with X509_FIELDS=on, and
//! chapulin.zig declares this file as chapulin.x509. No call returns a verdict about a
//! certificate. It sits in a file of its own for the reason chapulin_dnssec.zig does. docs/zig.md
//! is the reference.
const chapulin = @import("chapulin.zig");
const c = chapulin.c;

const has_fields = @hasDecl(c, "ch_x509_fields_read");

/// The bytes of a range the C calls gave, which lie in the caller's DER.
fn slice_of(range: c.ch_x509_range) []const u8 {
    return if (range.len == 0) &.{} else range.bytes[0..range.len];
}

fn range_of(bytes: []const u8) c.ch_x509_range {
    return .{ .bytes = bytes.ptr, .len = bytes.len };
}

/// What a call that takes one item off a list answered: true with an item, false at the list's
/// end, and error.Proto for bytes that are not an item.
fn took(code: c_int) error{Proto}!bool {
    if (code == 1) return true;
    try chapulin.from_code(error{Proto}, code);
    return false;
}

/// ch_x509_sequence_open: the content of one SEQUENCE that fills tlv.
fn open_sequence(tlv: []const u8) error{Proto}!c.ch_x509_range {
    var content: c.ch_x509_range = undefined;
    try chapulin.from_code(error{Proto}, c.ch_x509_sequence_open(&range_of(tlv), &content));
    return content;
}

/// The fields of one certificate (RFC 5280 section 4.1), each a slice of the caller's DER.
pub const Fields = if (has_fields) struct {
    /// TBSCertificate with its tag and length: the bytes the signature covers.
    tbs: []const u8,
    /// 1, 2 or 3.
    version: u8,
    /// serialNumber: the INTEGER's content.
    serial: []const u8,
    /// issuer and subject, each a Name with its tag and length, for Name.open.
    issuer: []const u8,
    subject: []const u8,
    /// notBefore and notAfter: "YYMMDDHHMMSSZ" or "YYYYMMDDHHMMSSZ".
    not_before: []const u8,
    not_after: []const u8,
    /// subjectPublicKeyInfo with its tag and length: the bytes an SPKI pin hashes.
    public_key_info: []const u8,
    /// The certificate's extensions, none where it has none.
    extensions: Extensions,
    /// signatureAlgorithm: the content of its OBJECT IDENTIFIER, and its parameters with their
    /// tag and length, or no bytes.
    signature_algorithm: []const u8,
    signature_parameters: []const u8,
    /// signatureValue: the BIT STRING's bytes.
    signature: []const u8,

    /// ch_x509_fields_read. error.Proto for bytes that are not one certificate in canonical DER.
    pub fn read(der: []const u8) error{Proto}!Fields {
        var fields: c.ch_x509_fields = undefined;
        try chapulin.from_code(error{Proto}, c.ch_x509_fields_read(der.ptr, der.len, &fields));
        return .{
            .tbs = slice_of(fields.tbs),
            .version = fields.version,
            .serial = slice_of(fields.serial),
            .issuer = slice_of(fields.issuer),
            .subject = slice_of(fields.subject),
            .not_before = slice_of(fields.not_before),
            .not_after = slice_of(fields.not_after),
            .public_key_info = slice_of(fields.public_key_info),
            .extensions = .{ .rest = range_of(slice_of(fields.extensions)) },
            .signature_algorithm = slice_of(fields.signature_algorithm),
            .signature_parameters = slice_of(fields.signature_parameters),
            .signature = slice_of(fields.signature),
        };
    }
} else @compileError("chapulin.x509.Fields needs X509_FIELDS=on");

/// The six fields of one Time (RFC 5280 section 4.1.2.5).
pub const Time = if (has_fields) struct {
    /// 0 to 9999.
    year: u16,
    /// 1 to 12.
    month: u8,
    /// 1 to the month's length in its year.
    day: u8,
    /// 0 to 23.
    hour: u8,
    /// 0 to 59.
    minute: u8,
    /// 0 to 59.
    second: u8,

    /// ch_x509_time_read: the fields of fields.not_before or fields.not_after
    /// (docs/decisions.md 279). error.Proto for a content that is no UTCTime or GeneralizedTime
    /// that RFC 5280 section 4.1.2.5 allows.
    pub fn read(content: []const u8) error{Proto}!Time {
        var date: c.ch_x509_time = undefined;
        try chapulin.from_code(error{Proto}, c.ch_x509_time_read(&range_of(content), &date));
        return .{
            .year = date.year,
            .month = date.month,
            .day = date.day,
            .hour = date.hour,
            .minute = date.minute,
            .second = date.second,
        };
    }
} else @compileError("chapulin.x509.Time needs X509_FIELDS=on");

/// The parts of one subjectPublicKeyInfo (RFC 5280 section 4.1.2.7), each a slice of the caller's
/// DER.
pub const PublicKey = if (has_fields) struct {
    /// algorithm: the content of its OBJECT IDENTIFIER, and its parameters with their tag and
    /// length, or no bytes.
    algorithm: []const u8,
    parameters: []const u8,
    /// subjectPublicKey: the BIT STRING's bytes.
    key: []const u8,

    /// ch_x509_public_key_read over Fields.public_key_info. error.Proto for bytes that are not
    /// one SubjectPublicKeyInfo, and for a BIT STRING with unused bits.
    pub fn read(public_key_info: []const u8) error{Proto}!PublicKey {
        var key: c.ch_x509_public_key = undefined;
        try chapulin.from_code(error{Proto}, c.ch_x509_public_key_read(&range_of(public_key_info), &key));
        return .{ .algorithm = slice_of(key.algorithm), .parameters = slice_of(key.parameters), .key = slice_of(key.key) };
    }

    /// ch_x509_public_key_check: whether the key is a key of its algorithm. The call takes
    /// rsaEncryption, P-256 and P-384, P-521 in a host server object, Ed25519 and ML-DSA-87,
    /// each to its RFC. error.Proto for any other key.
    pub fn check(key: PublicKey) error{Proto}!void {
        const parts: c.ch_x509_public_key = .{
            .algorithm = range_of(key.algorithm),
            .parameters = range_of(key.parameters),
            .key = range_of(key.key),
        };
        try chapulin.from_code(error{Proto}, c.ch_x509_public_key_check(&parts));
    }

    /// The two INTEGERs of an RSAPublicKey: the content of each, which Integer.read reads.
    pub const Rsa = struct {
        modulus: []const u8,
        exponent: []const u8,
    };

    /// ch_x509_rsa_public_key_read: the modulus and the exponent of an rsaEncryption key that
    /// check takes, each a slice of key.key. error.Proto for a key of another algorithm, and for
    /// one that check refuses.
    pub fn rsa(key: PublicKey) error{Proto}!Rsa {
        const parts: c.ch_x509_public_key = .{
            .algorithm = range_of(key.algorithm),
            .parameters = range_of(key.parameters),
            .key = range_of(key.key),
        };
        var modulus: c.ch_x509_range = undefined;
        var exponent: c.ch_x509_range = undefined;
        try chapulin.from_code(error{Proto}, c.ch_x509_rsa_public_key_read(&parts, &modulus, &exponent));
        return .{ .modulus = slice_of(modulus), .exponent = slice_of(exponent) };
    }
} else @compileError("chapulin.x509.PublicKey needs X509_FIELDS=on");

/// A Name's RelativeDistinguishedNames, one a call (RFC 5280 section 4.1.2.4).
pub const Name = if (has_fields) struct {
    rest: c.ch_x509_range,

    /// Opens Fields.issuer or Fields.subject. error.Proto for bytes that are not one SEQUENCE.
    pub fn open(tlv: []const u8) error{Proto}!Name {
        return .{ .rest = try open_sequence(tlv) };
    }

    /// ch_x509_name_next: the attributes of the next RelativeDistinguishedName, or null at the
    /// Name's end.
    pub fn next(name: *Name) error{Proto}!?Attributes {
        var attributes: c.ch_x509_range = undefined;
        if (!try took(c.ch_x509_name_next(&name.rest, &attributes))) return null;
        return .{ .rest = attributes };
    }
} else @compileError("chapulin.x509.Name needs X509_FIELDS=on");

/// One AttributeTypeAndValue: the content of its type's OBJECT IDENTIFIER, the tag of its value
/// and the value's content.
pub const Attribute = if (has_fields) struct {
    type: []const u8,
    value_tag: u8,
    value: []const u8,
} else @compileError("chapulin.x509.Attribute needs X509_FIELDS=on");

/// The attributes of one RelativeDistinguishedName, one a call.
pub const Attributes = if (has_fields) struct {
    rest: c.ch_x509_range,

    /// ch_x509_attribute_next.
    pub fn next(attributes: *Attributes) error{Proto}!?Attribute {
        var attribute: c.ch_x509_attribute = undefined;
        if (!try took(c.ch_x509_attribute_next(&attributes.rest, &attribute))) return null;
        return .{ .type = slice_of(attribute.type), .value_tag = attribute.value_tag, .value = slice_of(attribute.value) };
    }
} else @compileError("chapulin.x509.Attributes needs X509_FIELDS=on");

/// One Extension: the content of its identifier's OBJECT IDENTIFIER, its critical flag and the
/// content of its value's OCTET STRING.
pub const Extension = if (has_fields) struct {
    id: []const u8,
    critical: bool,
    value: []const u8,

    /// ch_x509_extension_value_check: whether the value is one that the extension may hold, by its
    /// RFC's notation and by the rules that RFC 5280 section 4.2 states on the value alone. An
    /// extnID that the call does not know passes. error.Proto for any other value.
    pub fn check(extension: Extension) error{Proto}!void {
        const fields: c.ch_x509_extension = .{
            .id = range_of(extension.id),
            .critical = @intFromBool(extension.critical),
            .value = range_of(extension.value),
        };
        try chapulin.from_code(error{Proto}, c.ch_x509_extension_value_check(&fields));
    }
} else @compileError("chapulin.x509.Extension needs X509_FIELDS=on");

/// A certificate's extensions, one a call.
pub const Extensions = if (has_fields) struct {
    rest: c.ch_x509_range,

    /// ch_x509_extension_next.
    pub fn next(extensions: *Extensions) error{Proto}!?Extension {
        var extension: c.ch_x509_extension = undefined;
        if (!try took(c.ch_x509_extension_next(&extensions.rest, &extension))) return null;
        return .{ .id = slice_of(extension.id), .critical = extension.critical != 0, .value = slice_of(extension.value) };
    }
} else @compileError("chapulin.x509.Extensions needs X509_FIELDS=on");

/// The tag of a GeneralName (RFC 5280 section 4.2.1.6): x509_fields.h's CH_X509_GENERAL_NAME_
/// values.
pub const GeneralNameTag = if (has_fields) enum(u8) {
    other = c.CH_X509_GENERAL_NAME_OTHER,
    email = c.CH_X509_GENERAL_NAME_EMAIL,
    dns = c.CH_X509_GENERAL_NAME_DNS,
    x400 = c.CH_X509_GENERAL_NAME_X400,
    directory = c.CH_X509_GENERAL_NAME_DIRECTORY,
    edi_party = c.CH_X509_GENERAL_NAME_EDI_PARTY,
    uri = c.CH_X509_GENERAL_NAME_URI,
    ip = c.CH_X509_GENERAL_NAME_IP,
    registered_id = c.CH_X509_GENERAL_NAME_REGISTERED_ID,
} else @compileError("chapulin.x509.GeneralNameTag needs X509_FIELDS=on");

/// One GeneralName: its tag and its content.
pub const GeneralName = if (has_fields) struct {
    tag: GeneralNameTag,
    value: []const u8,
} else @compileError("chapulin.x509.GeneralName needs X509_FIELDS=on");

/// The GeneralNames of a subjectAltName extension, one a call.
pub const GeneralNames = if (has_fields) struct {
    rest: c.ch_x509_range,

    /// Opens the value of a subjectAltName extension. error.Proto for bytes that are not one
    /// SEQUENCE.
    pub fn open(value: []const u8) error{Proto}!GeneralNames {
        return .{ .rest = try open_sequence(value) };
    }

    /// ch_x509_general_name_next.
    pub fn next(names: *GeneralNames) error{Proto}!?GeneralName {
        var name: c.ch_x509_general_name = undefined;
        if (!try took(c.ch_x509_general_name_next(&names.rest, &name))) return null;
        return .{ .tag = @enumFromInt(name.tag), .value = slice_of(name.value) };
    }
} else @compileError("chapulin.x509.GeneralNames needs X509_FIELDS=on");

/// The KeyPurposeId values of an extendedKeyUsage extension, one a call (RFC 5280 section
/// 4.2.1.12).
pub const Objects = if (has_fields) struct {
    rest: c.ch_x509_range,

    /// Opens the value of an extendedKeyUsage extension. error.Proto for bytes that are not one
    /// SEQUENCE.
    pub fn open(value: []const u8) error{Proto}!Objects {
        return .{ .rest = try open_sequence(value) };
    }

    /// ch_x509_object_next: the content of the next OBJECT IDENTIFIER, or null at the list's end.
    pub fn next(objects: *Objects) error{Proto}!?[]const u8 {
        var oid: c.ch_x509_range = undefined;
        if (!try took(c.ch_x509_object_next(&objects.rest, &oid))) return null;
        return slice_of(oid);
    }
} else @compileError("chapulin.x509.Objects needs X509_FIELDS=on");

/// The value of a basicConstraints extension (RFC 5280 section 4.2.1.9).
pub const BasicConstraints = if (has_fields) struct {
    /// True for cA TRUE.
    ca: bool,
    /// The content of the pathLenConstraint INTEGER, which Integer.read reads, or null where it is
    /// absent.
    path_len: ?[]const u8,

    /// ch_x509_basic_constraints_read. error.Proto for bytes that are not one BasicConstraints.
    pub fn read(value: []const u8) error{Proto}!BasicConstraints {
        var constraints: c.ch_x509_basic_constraints = undefined;
        try chapulin.from_code(error{Proto}, c.ch_x509_basic_constraints_read(&range_of(value), &constraints));
        const path = slice_of(constraints.path_len);
        return .{ .ca = constraints.ca != 0, .path_len = if (path.len == 0) null else path };
    }
} else @compileError("chapulin.x509.BasicConstraints needs X509_FIELDS=on");

/// The value of a keyUsage extension (RFC 5280 section 4.2.1.3).
pub const KeyUsage = if (has_fields) struct {
    /// ch_x509_key_usage_read: the mask of the extension's bits, bit i of the mask for bit i of
    /// the BIT STRING, as x509_fields.h's CH_X509_KEY_USAGE_ values name them. error.Proto for
    /// bytes that are not one KeyUsage.
    pub fn read(value: []const u8) error{Proto}!u16 {
        var bits: u16 = undefined;
        try chapulin.from_code(error{Proto}, c.ch_x509_key_usage_read(&range_of(value), &bits));
        return bits;
    }
} else @compileError("chapulin.x509.KeyUsage needs X509_FIELDS=on");

/// The value of a subjectKeyIdentifier extension (RFC 5280 section 4.2.1.2).
pub const SubjectKeyIdentifier = if (has_fields) struct {
    /// ch_x509_subject_key_identifier_read: the content of the OCTET STRING, which may hold no
    /// byte. error.Proto for bytes that are not one OCTET STRING.
    pub fn read(value: []const u8) error{Proto}![]const u8 {
        var key_identifier: c.ch_x509_range = undefined;
        try chapulin.from_code(error{Proto}, c.ch_x509_subject_key_identifier_read(&range_of(value), &key_identifier));
        return slice_of(key_identifier);
    }
} else @compileError("chapulin.x509.SubjectKeyIdentifier needs X509_FIELDS=on");

/// The value of an authorityKeyIdentifier extension (RFC 5280 section 4.2.1.1). Each field is
/// null where the extension leaves it out.
pub const AuthorityKeyIdentifier = if (has_fields) struct {
    /// keyIdentifier: the content of its OCTET STRING, which may hold no byte.
    key_identifier: ?[]const u8,
    /// authorityCertIssuer: its GeneralNames, one or more.
    issuer: ?GeneralNames,
    /// authorityCertSerialNumber: the content of its INTEGER, which Integer.read reads.
    serial: ?[]const u8,

    /// ch_x509_authority_key_identifier_read. error.Proto for bytes that are not one
    /// AuthorityKeyIdentifier.
    pub fn read(value: []const u8) error{Proto}!AuthorityKeyIdentifier {
        var identifier: c.ch_x509_authority_key_identifier = undefined;
        try chapulin.from_code(error{Proto}, c.ch_x509_authority_key_identifier_read(&range_of(value), &identifier));
        return .{
            .key_identifier = if (identifier.has_key_identifier != 0) slice_of(identifier.key_identifier) else null,
            .issuer = if (identifier.issuer.len != 0) GeneralNames{ .rest = identifier.issuer } else null,
            .serial = if (identifier.serial.len != 0) slice_of(identifier.serial) else null,
        };
    }
} else @compileError("chapulin.x509.AuthorityKeyIdentifier needs X509_FIELDS=on");

/// One INTEGER as a sign and an absolute value, such as the serial number in Fields.serial.
pub const Integer = if (has_fields) struct {
    /// True for a value below zero.
    negative: bool,
    /// The absolute value, most significant byte first, with no leading byte of 0. It is a slice
    /// of the caller's buffer, and the value zero is one byte of 0.
    abs: []const u8,

    /// ch_x509_integer_read. content is the INTEGER's content, and buffer holds content.len bytes
    /// or more. error.Proto for content of no byte, of more than 65,535 bytes, or not in its
    /// shortest form. error.Cap for a shorter buffer.
    pub fn read(content: []const u8, buffer: []u8) error{ Proto, Cap }!Integer {
        var len: usize = undefined;
        var negative: u8 = undefined;
        const code = c.ch_x509_integer_read(&range_of(content), buffer.ptr, buffer.len, &len, &negative);
        try chapulin.from_code(error{ Proto, Cap }, code);
        return .{ .negative = negative != 0, .abs = buffer[0..len] };
    }
} else @compileError("chapulin.x509.Integer needs X509_FIELDS=on");

/// The arcs of one OBJECT IDENTIFIER (X.690 section 8.19).
pub const Arcs = if (has_fields) struct {
    /// ch_x509_object_arcs_read (docs/decisions.md 281): the arcs of oid, an identifier's
    /// content as the readers give it, as a slice of buffer. buffer holds oid.len + 1 arcs or more.
    /// error.Proto for content that is no identifier's content. error.Cap for a shorter buffer,
    /// and for a subidentifier past 64 bits.
    pub fn read(oid: []const u8, buffer: []u64) error{ Proto, Cap }![]u64 {
        var count: usize = undefined;
        try chapulin.from_code(error{ Proto, Cap }, c.ch_x509_object_arcs_read(&range_of(oid), buffer.ptr, buffer.len, &count));
        return buffer[0..count];
    }
} else @compileError("chapulin.x509.Arcs needs X509_FIELDS=on");

/// The characters of one string of a certificate, one a call.
pub const Characters = if (has_fields) struct {
    tag: u8,
    rest: c.ch_x509_range,

    /// The characters of content, a string whose tag byte is tag: Attribute.value with
    /// Attribute.value_tag.
    pub fn init(tag: u8, content: []const u8) Characters {
        return .{ .tag = tag, .rest = range_of(content) };
    }

    /// ch_x509_character_next: the code point of the next character, or null at the string's
    /// end. error.Proto for a tag of no string type the call reads, and for bytes that are no
    /// character of the type.
    pub fn next(characters: *Characters) error{Proto}!?u21 {
        var character: u32 = undefined;
        if (!try took(c.ch_x509_character_next(characters.tag, &characters.rest, &character))) return null;
        return @intCast(character);
    }
} else @compileError("chapulin.x509.Characters needs X509_FIELDS=on");
