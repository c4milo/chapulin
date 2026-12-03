// The extension pool of the TRUST=webpki certificate differential
// (test/diff_webpki_cert.h), whose random extension lists draw from it.
// Included by that file alone.
#ifndef CH_DIFF_WEBPKI_CERT_POOL_H
#define CH_DIFF_WEBPKI_CERT_POOL_H

// One pool entry: an extnID and an extnValue, both as hex.
typedef struct {
    const char *oid;
    const char *value;
} diff_cert_pool_entry;

// keyUsage, extendedKeyUsage, basicConstraints and subjectAltName values
// on both sides of their rules, unknown extensions, an extnID that is not
// minimal, and subjectKeyIdentifier and authorityKeyIdentifier values that
// decode and that do not. Two values end their SEQUENCE before the
// extnValue ends and leave a well-formed element after it, so only the
// rule that the SEQUENCE fills the extnValue refuses them.
static const diff_cert_pool_entry diff_cert_pool[] = {
    {"551d0f",           "03020780"                                        },
    {"551d0f",           "03020106"                                        },
    {"551d0f",           "03020520"                                        },
    {"551d0f",           "030205a0"                                        },
    {"551d0f",           "03020781"                                        },
    {"551d0f",           "0303078080"                                      },
    {"551d0f",           "0302030400"                                      },
    {"551d25",           "300a06082b06010505070301"                        },
    {"551d25",           "300a06082b06010505070302"                        },
    {"551d25",           "301406082b0601050507030206082b06010505070301"    },
    {"551d25",           "3000"                                            },
    {"551d25",           "300c06082b060105050703010600"                    },
    {"551d25",           "300b06082b0601050507030105"                      },
    {"551d25",           "300a06082b060105050703010603551d25"              },
    {"551d13",           "3000"                                            },
    {"551d13",           "30030101ff"                                      },
    {"551d13",           "30060101ff020100"                                },
    {"551d13",           "30070101ff02020080"                              },
    {"551d13",           "30070101ff02027fff"                              },
    {"551d13",           "30080101ff0203008000"                            },
    {"551d13",           "30060101ff0201ff"                                },
    {"551d13",           "30070101ff02020005"                              },
    {"551d13",           "3003010100"                                      },
    {"551d13",           "3003020100"                                      },
    {"551d13",           "30050101ff0500"                                  },
    {"551d13",           "30030101ff020100"                                },
    {"551d11",           "3011820f73332e6578616d706c652e74657374"          },
    {"551d11",           "3000"                                            },
    {"551d1e",           "3000"                                            },
    {"551d20",           "300630040602a001"                                },
    {"2b06010505070101", "3000"                                            },
    {"551d800f",         "03020780"                                        },
    {"551d0e",           "041408ee7cfbcd51fcd6ceebe6120ef1657ba018a03e"    },
    {"551d0e",           "0400"                                            },
    {"551d0e",           "020101"                                          },
    {"551d0e",           "0401aa00"                                        },
    {"551d23",           "30168014e7ab73f72604d2cb3329676f5806ce7be8baef17"},
    {"551d23",           "3000"                                            },
    {"551d23",           "30098001aaa10100820107"                          },
    {"551d23",           "300482020080"                                    },
    {"551d23",           "30068201078001aa"                                },
    {"551d23",           "3002a100"                                        },
    {"551d23",           "300482020001"                                    },
    {"551d23",           "0400"                                            },
};
#define DIFF_CERT_POOL_COUNT (sizeof diff_cert_pool / sizeof diff_cert_pool[0])
// The range of the two key identifiers' entries, which a seeded list
// draws from: the first one and the count.
#define DIFF_CERT_KEY_ID_FIRST 32
#define DIFF_CERT_KEY_ID_COUNT (DIFF_CERT_POOL_COUNT - DIFF_CERT_KEY_ID_FIRST)

#endif
