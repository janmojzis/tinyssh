#include <limits.h>

#include "sshcrypto.h"
#include "crypto_xof_shake256.h"

struct mldsa87_codec {
    long long bytes;
    void (*put)(struct buf *, const unsigned char *);
    int (*parse)(unsigned char *, const unsigned char *, long long);
    const char *put_name, *parse_name;
};

static const struct mldsa87_codec pk_codec = {
    sshcrypto_MLDSA87_P384_PUBLICKEYBYTES, mldsa87_p384_putsignpk,
    mldsa87_p384_parsesignpk, "mldsa87_p384_putsignpk",
    "mldsa87_p384_parsesignpk"};

static const struct mldsa87_codec sig_codec = {
    sshcrypto_MLDSA87_P384_BYTES, mldsa87_p384_putsignature,
    mldsa87_p384_parsesignature, "mldsa87_p384_putsignature",
    "mldsa87_p384_parsesignature"};

enum mldsa87_operation { MLDSA_PUT, MLDSA_PARSE };

/* Keep canaries off the original vector, including the message after sm. */
static long long test_mldsa87_codec(const struct mldsa87_codec *codec,
                                    long long offset, enum mldsa87_operation op,
                                    unsigned char *out, long long outlen,
                                    const unsigned char *in, long long inlen) {
    void *x_storage = callocplus(inlen);
    void *x2_storage = callocplus(inlen);
    void *y_storage = callocplus(outlen);
    void *y2_storage = callocplus(outlen);
    unsigned char *x = (unsigned char *) aligned(x_storage, inlen) + offset;
    unsigned char *x2 = (unsigned char *) aligned(x2_storage, inlen) + offset;
    unsigned char *y = (unsigned char *) aligned(y_storage, outlen) + offset;
    unsigned char *y2 = (unsigned char *) aligned(y2_storage, outlen) + offset;
    const char *name = op == MLDSA_PARSE ? codec->parse_name : codec->put_name;
    long long result;

    memcpy(x, in, inlen);
    memcpy(x2, in, inlen);
    double_canary(x2, x, inlen);
    output_prepare(y2, y, outlen);
    if (op == MLDSA_PARSE) {
        result = codec->parse(y, x, inlen);
        if (result) memcpy(out, y, outlen);
    }
    else {
        struct buf blob = {y, 0, outlen};
        codec->put(&blob, x);
        if (blob.len < 4 || blob.len > outlen) {
            fail("%s returned an invalid length %lld\n", name, blob.len);
            exit(100);
        }
        if (!valgrind && memcmp(y + blob.len, y2 + blob.len, outlen - blob.len))
            fail("%s writes past the encoded blob\n", name);
        result = blob.len;
        memcpy(out, y, blob.len);
    }
    input_compare(x2, x, inlen, name);
    output_compare(y2, y, outlen, name);
    free(y2_storage);
    free(y_storage);
    free(x2_storage);
    free(x_storage);
    return result;
}

/* Example signature from draft-ietf-sshm-composite-sigs-04, made by the example
 * key over the string "Was I sleeping, while the others suffered?". */
static const char mldsa87_p384_draft_message[] =
    "Was I sleeping, while the others suffered?";
static const char mldsa87_p384_draft_signature[] =
    "000000107373682d6d6c64736138372d703338340000127ba0e70f017cf3c4c804e6614a"
    "0ce1d4ee8f262cd752324b6c1d246aa1f728c7fb0bcebdf95ed890e373e1da430021a335"
    "e5a5943b4468dcfa5fd1af9ff63730054832f734586a613f5e3e75a5a55cdafe73bcca8f"
    "8d724177634e7c1ed1133d1c67cbba867a9283aaed797b54d9e0836634809933a7ce270f"
    "67e09065189b524600f635236894ac7957b8358487b489e0d75deab95856e2778a24da06"
    "2c3a411e9eadd0378640e8a389f6b617c2b47755f6d48e7f521cf17910a26fa310277e88"
    "3b650f8fede6de3ffecbcc84620f72d6422659b34803e9b741f571381b1c850237acfecb"
    "85453bc8cd4fff0b78a28a0cbb13ebf201785f187dfb1eda3a5245817bf2aa0881089901"
    "4cae86bd11cc025099c8d439b4d07c2daa21d935bf341f41bfb248f794db3d89f14b0f23"
    "62836e6bf5e85e68ca79aa02c63aa7225b83c7670c3186ef416546ce690994f56fb6564e"
    "7113afe105932ddeceb9d636b619c5b43e5c2d44a73b35628d1774de0b48c804f7f9da93"
    "f9c6639cb1fb609a2f91f45300ab4df00ae57c48f14db446c0660a70cee5e6566176e00d"
    "0c8466d2d1e0243cacb5bc8fb46ef1e17fd49c35365365c9ed7d8b32549826fa5489d2c8"
    "ff279cc9ddb0a4e4af484fa105536fccada2ffbca1d38bb8660fae7d1ad038d7e65bd237"
    "1e01f1acb548b06fdf45327aa856310cc44f7fe54a06b3c1d7094a518ad39423905a0302"
    "708f7d1b3ef768389c1a868278133c14742c31bde1835157b2393d7213c8aabe63f49054"
    "9f56b8fb14cb05f89bab688c830f353c7e7f99dc0e03103bf8d7267b1b973f4b26c134b2"
    "d0c0025a0b8b4942c7e038108ba7ac44b73d75fb072f7b6fc9b8c7fc40f3597db5f5b4d1"
    "e672c2ba5faa6ed67c19b4ab47af7a784c384fd06782503a4424783f8319eb680345072c"
    "215a33f32c53241de9c93e8a95e80a396a808698dfc67758dcfed294635e2861ae790e16"
    "bc800ec7ec95ecdf90f9eb20e54a856128912e019c61cfa20eeccc669460ce7f5f4dcce0"
    "fc25b732988afe44707d3894a21e0a440b4ba1d85abe1418b9fd380254b54912ae87384c"
    "e8158b0fe9a609dcf8f70a150467a9d5b03a4879a19d76b67d59c83d8e38eb429fe16c05"
    "7e645b52ca9dd7a9f8528dfe2f61202f596ab82126dfa46ea7bac82ef483f8180822ae0c"
    "4af93f956adfad9251092138c2735800aa15244309f8db603ff07290e9c0f795f464efad"
    "5609bba8f209feacb408938f9dfa0e2f094e82d3ca19548fc520e8de9df9eff66a8585a2"
    "60c91ede03d7b7c3871ff96897aec1c594e3ec0cd12b611ca2e74e78ece2d85fb1c415f7"
    "fbd34a64e7b5cd7e8e3804e4901fd0d1c986482bc91c4604e28c8f190b5b168555a63a86"
    "c0cf5cb7c9e6d694aed673905ed25e53b4d3e8a3a607a93e7e97971d202f4d7bd1a0aea8"
    "9ecb761856e185a09e90f0566b873021d93f0be757e7b2492d497237b90713c728bc3143"
    "86e28b2508748b80f59042eb4db0f6e1763f82e18ff8111f2655aba6e0571c888ef76153"
    "7ad5033222f09fbff771e01b2ed68bc7949bff30627d992b830751b1b34bb6298b1b2d6f"
    "050da5c107da2e923f5dea68748814c6d2cb55c576b07bffcb4578d1ec99f401eaccf638"
    "ff3471a23c8f3d1e180f044976a69d95cb3f5bc67081a4efc06b50d36fd907886a5d1c1f"
    "664f0a5c23c97aaed0fe9b3795a500a34bf3ab45d872688d16d25d826712876ef65ae737"
    "3e8846152f8c5c96d44079d53a9f9775035bd06168e51c96487b76eb335766e8fc859d29"
    "760629cba0e20e2c4a0f029876469d46276e4eb963f844e05c96851af2b545569c1b82a6"
    "0d0d795a43cd6740441b14e9ae320f93018b4d316ca4f81968fe0ad5d10ffc72148b15ac"
    "ad18007d1dc8e22271afba1211f672c6359e262c24299705e60d6d0aef24fca0c1302fb9"
    "ea9857f0d5a374c41dcc0a4660d85925ffabd4461da80545eecbb75df01402b3f7012e15"
    "d7c7343e77ce6eb6f372cf87302eb7b8581a98c5aaae0b462593e0d5485db66e84adbdc4"
    "b153dc51ffb300274f05027d5412b91b6fe8a9c94c9a9ff59644b173e8837c1191b4cd56"
    "2cac1cc9c4c4a4c8088293680f00282f74e67d753506dbcec029ad50dda4c84c026fb710"
    "a0e36944aab4ab7905830ca5b51a5238c7a657803d8faf7e666010bf463bd454a0137a17"
    "7f58d3844516080855fd26e471f6be033d3af0cf732306b1b82d995f3eef7abbb7cb3807"
    "00a033a116cbbdf1e28057a6f93f91bcce0840bf0dc887192838bf6987f7ca96f133de47"
    "814aa132149271e7ffceeb0e3fff22e1bff445209b086398ec1b7638b1c1195848f69a0f"
    "294584f7215e75f08b8708521e22270ac01ce6de2de7fb6e7214ed71ffaa386690f7b77e"
    "34af6789ce134061d762e253174c05caf71d8cf5e5f9fc082dd5431512d2060ed8cb5880"
    "6776165442cc7f055c80e015ad6a313bda7a9494ff896a57c72f0b1aec8919cd5415150b"
    "ff9d1d6e879caab4b67133b4d831bf01622c32d655bcffb827b4b9de0b04e22ea7051487"
    "982f3784e58d33650f7ba624cb129010ebf09eff163784facf7f49b58d5a40d5128af7dc"
    "97a4c716beca6660fb3ded466aa9ba2838872425561fcc0b90281e279e537c85f2890e2b"
    "19cdd6e977db089b949f4887a0e419d149291876f19f732da182758954fd35f0129b707c"
    "e5808fbc8189ba6ea26e12d6db3537000218c41c8703282d9d0cd8993b88cfd27cb8df60"
    "a9b49a3779623df6814c692f9885d08311ca3c99c6eade1d6bb57781f410b231efe87d5e"
    "33fbfa3f27a87ec7d0905eb268819b6f589d267f3c9ed97ca094c6f6a2d90c49561f40d6"
    "fbf286b27998481fb4efe52aa64d244e63b12cbc13aa7a2fbf8aa8ee9b8490fcdc9aae40"
    "06c897976ec9350c9e36dd4f739be33e4be6c9f448e203c349db4684def3d2a8e2eaf9ef"
    "81a463af9f004373ad88ae7c3e68639960f0567952c9c26d7f7957f6abb9bb3df67f5e2e"
    "e3776c3d99025ecd827c96bd05bd5e4e0860a479bb6ea892bcf9379fe72af09bfe83986f"
    "d16c380605610bef5cc68c417fb7cc4fc1dd7b1905cf0fa90dd1fc26911767636c646871"
    "85e74ed5cd0e0da9b088c8a750f9a90342122b524424784be3dd1a9b2ea7fab6dcc8f195"
    "4cf1cc67ad9fc8bca7057f0a87d8268e3ece4e2f3274942bd8c1bb585c0977485beff791"
    "9957e313a9ecd5c34f004b1e2489773bdd050c0deec531a44de238e82c1b8b9ac2d5e00e"
    "b0efc737245ff65e202060e4115e609a6bcbf7f3af88e57f2f1f2eafa452c413371b5447"
    "a3643cb4cd219db0cb50667f96298bc81da7be9c0458e136f9af096b2a5b26a6fe72e27f"
    "eb77a9610bd5de41c67bb0378a8ba672fd8f31613f6cb9e65cb930a855d675ed73cd260f"
    "c31a139e8a50444bad5b330ae09a820353d0961cdcac763106922895b89bb42c9d229f93"
    "dff4c4e305c3d5c9c66742c36830c14e49d7f45004d385966edaae13a0f9a955cdf3b1fd"
    "3ed19498a963163e7a9dc1d6ee5db4beda419fde50681238bac07e9940be7bf639d5b007"
    "91d77c0a221bd124cdd677935e6507f32e966b1284623a7d5bb9756ed6d391daddfd5b69"
    "afd982b50c562afa5ad82c139cea5b09e53c2047f22e6c6cc00187806d6cdc8ab8f76d70"
    "6a65e8dde96e433137bf3b5ef35dc35b7f28299a9eb7812f399cf01d3bfff44299a25575"
    "200e75be0275bc0816faefd7d47acec7cd868f2f232e7ab83bab2a40c7f83ced9c190920"
    "90d6b64f2d1ffbb47dd07b97413c78c7a69c1a31cf8ba4e67321fd24122d0b5384946854"
    "9ed19061738fedc04ac27696829d11425651b461665a6e179c10c4ed4e07d2928b797280"
    "c4e1e9b7c92c4fa0374634638deecb82fda08770a33efff17ddcd4a642ad9a5d54935218"
    "eb522f30aeec0688619a0244791847769a9f8e1d5c752507cad9a102de308f9a53779eea"
    "8aaf8a031298e7bddeeeb3a9f8d600f0832ef9a888587f18d193d5db92e535ecafb69818"
    "b40bc90e4c2c1a30538a7055d2aa7364b843a7f836e65f87ccfebf81d6e0fb4ba677654a"
    "adab525010bece9185121d1f3672861c1955f5a7a83ca27c248df1e27974f771748c0fdd"
    "b9798a504c4aab7331a0e279833e6a2ba778216ba11049941a17be5b3da1d9d9c6113450"
    "69f85b5eda8ffba8c877236d59015668b4853bc5090f60cea534d500f945412267d03c22"
    "5a69dad8a157ffdbabc69d26c03169ee009e3995c183b551ca5d89a72e85fdce1435c735"
    "a28e51308e173a3faff4d446035c0d511e41cccda36924952c43ab8448e23a54ab288165"
    "4f4e60068114bc321f08de4ac96aae668157bb0da6149a8279d0f983a214216e19f44b7b"
    "bd2b8b47d502d222eebfdebca65b09063bd088737d37f5dd1fd25adb516cb7437513a594"
    "dcbddcfad3756d79e56f8de0f2f16399035da6c48c8456c658b7fd243c838f1b2151630e"
    "fac23dac579fcafa1440c379111638378143a16acbe9c9155684c50b91bbd9f64d419af8"
    "b5679c6e3545f6cd586455c487fb87c3ea847d9706fe861568789e53fca001477aa89443"
    "1971e5edbb7d3acc126a40578b37caf0f5c6f5cee753252c1bb3b8ac54b4659c8be7f3df"
    "64af04bafd30a426c73d779a2d5e09b3062ee0a505bf25dedebc166008447f770e540c4c"
    "348393448d78ffa5406666dc09f0ea07294388da2402e272c98cf5b9b69a7e7223db3b90"
    "12c24adcf2ef3c3d9a9f046dd6fd7f0685b78b02ce10f425b842b64cc3f6a74e7743be0f"
    "3a6a0c9631dcb909d150bfc84b092709d46271897b64a0bbf402fe571f8548a793d1bb39"
    "5f7eb2ba1972e6e2a62d11a1f2fb67e94639ad644ef73e1327eae831cc55bf2385fac1ab"
    "8119f0e36e8a2c2d01541292bdddb3dc0f41faf618bce6839c076ea69cb04dd1faad969d"
    "ed3eade0ae606cdbd09fec4f71ccd38c411b204ba621b6fc756dcb4149060aca37ba410f"
    "8cb6ef80371c6c3fc54117d7c7697336081634e85f19efd75d7906bdf249199e9c8f1fee"
    "c1caaa352ee10ab95429f6447a5aeacf2550df5d8bceaee0191c5112f1d523a0d844d48e"
    "148a3da44b302d19a2248bd1e469a70356e60289ea05a6a2748a0af26693bdf9947be6d1"
    "0b8a544c1b4b136da39aeb8895970235271ebd326bf0ef4a65fb571842385621e3915659"
    "e11f41735dc3f93926c947e5fafe0eef70cbe4aae95116b055bc2d54252e9b8cac6562a9"
    "d3b4c3382ae0c6179728d21b926cd7192a85aaf1a12ca51c6c84bbcd64c78794530a5c18"
    "823dabb71d5d7058bcb0cb1f495605cf1ec77ee37b33c3d60a8a9f5d5c5f8a4fe58db9a0"
    "29f42b4d3f285286aeebc60bdb187dd970cc36a660f48d8c866abf8d5eced3cc10ef8941"
    "d65ebe13cb3c0248bc8f57a4d45ca58efd9e15be6c900dda6b86041676ee8d67c102b784"
    "e13f96ae73c0e54325743bfaa63d12ce39ec1ff08408d733e90d316cd7a84441b918a9ec"
    "1f63e3b8413da25ee5f6da9c7602b0a3b26993d98e41be561b4501cb643cb8ed25528b1b"
    "803bb4c7174573aae33e3d22816af0fab856fb112416f0195380678ec8a515508c651258"
    "b3f90a1a3ff8f4d121b5ed8986a04c86140653d9b69845b4bacf84de72def4df4c2f6c25"
    "b22518338215fc6708a44b0040660195d471ffefcf5c2f0e878f56524ac62c5a55e6ec7d"
    "38946d78975444b05f6339a762d9302b6bd398c9e70f6172383b69ce146df2abf358dc46"
    "5b3de390e9e394b99145bd945a5deb572fa55b13a003176cd85c9d2b3960ecefcafeebcb"
    "e54ed58cc629b6b5f6f8bc862971d897c07dcfda4a4714f210742f0b67ec7f3f61e1cde6"
    "03a8e3db7fc238ca5bc265a5d5fc51d5304beccda7eb20b5a9e4664b50fe562647640a7e"
    "ad68d26c1a237bf604392927fcad08bd86b3c9dc5420d6c01786c9883c24459f4c5ed15f"
    "35fc806876a5516f030f7655d87211040cddad862fe92bae2bbdfdaadebcfcc57ba67b7f"
    "a59e7ff19b8b5d3f885a7714d0be36e0230f7bcf734a15775f80a9ffe634929d63a42394"
    "f5ab5f658e64c41911e47964a11728ad3c155abdd10d176d946df9d02daee1a3e486e565"
    "c16b9ad8b07a4c39fa4e260470773ac9a000cc39275701ae1dd6da7f0dc4c52d05e01e07"
    "7f1439d5a7b43e89b10ccfca4377270efe4173d7e32362b34e22c06597ee5f700fff4942"
    "4907b45ea3a706e1c6d03cf4614c1bc0f6dd65e2d7658d3e7f5b76c97aeec2ebeea3129d"
    "b49f5ef1a6794f74c62179712312f07ddd34a53000d345ac33766157077005ca7cb07e5d"
    "f67a95a559e4950df016343abf682be08585d8af881fb7854774d5bed2d84f57c0d49c27"
    "82c5584bdb838c1d2bf5969f8148d7a7ba3671a89b9849d98e95a957161df1570007383b"
    "485b8b99dd2b40e2606d818c95b0e42029335d6ca7e11a4898df131c78acdbfbfd171c37"
    "54647ef356a0ccf2f7f80000000000000000000000000000000000000000000000000009"
    "0c131a1e252c320000003033702ea9303cd2a37db4ad041300adfcb8cbee9552f8c022a6"
    "16e012f3b071a4e1eb01135a8097bd7bc303c19df8e7dc00000030360743479220019260"
    "e6eb2107bdcaba8de3726ce7cbd0b65dccc0b407738b1fa494431f683d422a88fa3ea549"
    "f7ba9d";

/* pk is the public key from the draft */
static void test_sign_mldsa87_p384_draft(long long offset,
                                         const unsigned char *pk) {
    enum {
        WIRE_BYTES = (sizeof mldsa87_p384_draft_signature - 1) / 2,
        MESSAGE_BYTES = sizeof mldsa87_p384_draft_message - 1,
        SM_BYTES = sshcrypto_MLDSA87_P384_BYTES + MESSAGE_BYTES
    };
    unsigned char wire[WIRE_BYTES], sm[SM_BYTES], opened[SM_BYTES];
    const long long offsets[] = {0, crypto_sign_mldsa87raw_BYTES,
                                 sshcrypto_MLDSA87_P384_BYTES};
    long long opened_len;

    test_unhex(wire, mldsa87_p384_draft_signature, sizeof wire);
    if (!test_mldsa87_codec(&sig_codec, offset, MLDSA_PARSE, sm,
                            sshcrypto_MLDSA87_P384_BYTES, wire, sizeof wire)) {
        fail("mldsa87-p384 rejected the encoding of the draft signature\n");
        return;
    }
    memcpy(sm + sshcrypto_MLDSA87_P384_BYTES, mldsa87_p384_draft_message,
           MESSAGE_BYTES);
    if (mldsa87_p384_open(opened, &opened_len, sm, sizeof sm, pk) != 0 ||
        opened_len != MESSAGE_BYTES ||
        memcmp(opened, mldsa87_p384_draft_message, MESSAGE_BYTES) != 0)
        fail("mldsa87-p384 rejected the draft signature\n");
    for (int i = 0; i < 3; ++i) {
        sm[offsets[i]] ^= 1;
        if (mldsa87_p384_open(opened, &opened_len, sm, sizeof sm, pk) != -1)
            fail("mldsa87-p384 accepted a modified draft signature\n");
        sm[offsets[i]] ^= 1;
    }
}

static void test_sign_mldsa87_p384_vector(long long offset) {
    /* Public-key example and SHA-256 SSHFP from
     * draft-ietf-sshm-composite-sigs-04. */
    static const unsigned char seed_input[] =
        "We have time to grow old. The air is full of our cries";
    /* The draft uses the last 48 seed bytes directly as its P-384 scalar. */
    static const char draft_p384_pk[] =
        "140e8b240a044886ae4e9704dac6be8c8da605ce962639186"
        "68e5a63a112e09b1286f82e2679018996c6a7bbcf4e31b86b"
        "4808e8a7e95a794ac62d758e3f2bef36d576dea502968cd52"
        "76aa48e4a44e90fef7b3f172af030b8f399a045b22d69";
    static const unsigned char fingerprint[crypto_hash_sha256_BYTES] = {
        0xdb, 0x7f, 0xee, 0xc1, 0x02, 0xec, 0x9b, 0xad,
        0x80, 0x5f, 0x2a, 0x06, 0x80, 0x69, 0xc5, 0xa3,
        0x24, 0xab, 0x92, 0x8e, 0x9b, 0xca, 0x04, 0xce,
        0x20, 0xc4, 0x74, 0x2c, 0x9b, 0x89, 0x3c, 0xdd,
    };
    /* ECDSA signature hash for the hashed private scalar, with seed entropy
     * 0x20..0x4f and per-attempt entropy 0x50..0x7f. */
    static const unsigned char p384_signature_hash[crypto_hash_sha256_BYTES] = {
        0x26, 0x3c, 0xe0, 0x8e, 0xb1, 0xbb, 0xa6, 0xd4,
        0x54, 0xf7, 0xf1, 0x24, 0x11, 0xbb, 0xbb, 0x5e,
        0x40, 0xa0, 0x70, 0x73, 0x23, 0xf2, 0x32, 0x85,
        0xe2, 0xbc, 0x5f, 0x10, 0x33, 0x27, 0xd8, 0xd7,
    };
    enum { SIGNATURE_BYTES = sshcrypto_MLDSA87_P384_BYTES };
    unsigned char pk[sshcrypto_MLDSA87_P384_PUBLICKEYBYTES];
    unsigned char sk[sshcrypto_MLDSA87_P384_SECRETKEYBYTES];
    /* A longer payload makes the source and destination overlap in place. */
    unsigned char message[SIGNATURE_BYTES + 1] = "hybrid signature";
    unsigned char sm[SIGNATURE_BYTES + sizeof message];
    unsigned char opened[sizeof sm];
    unsigned char raw_pk[sizeof pk], raw_sig[SIGNATURE_BYTES];
    unsigned char wire[SIGNATURE_BYTES + 128];
    unsigned char hash[crypto_hash_sha256_BYTES];
    long long wirelen;
    long long mlen = sizeof message, smlen, opened_len;

    knownrandombytes_clear();
    crypto_xof_shake256(knownrandombytes_r, sizeof sk, seed_input,
                        sizeof seed_input - 1);
    knownrandombytes_pos = 0;
    if (mldsa87_p384_keypair(pk, sk) != 0) {
        fail("mldsa87-p384 key generation failed\n");
        return;
    }

    smlen = 1;
    if (mldsa87_p384_sign(sm, &smlen, message, -1, sk) != -1 || smlen != 0)
        fail("mldsa87-p384 accepted a negative message length\n");
    smlen = 1;
    if (mldsa87_p384_sign(sm, &smlen, message, LLONG_MAX, sk) != -1 ||
        smlen != 0)
        fail("mldsa87-p384 accepted an overflowing message length\n");
    opened_len = 1;
    if (mldsa87_p384_open(opened, &opened_len, sm, -1, pk) != -1 ||
        opened_len != 0)
        fail("mldsa87-p384 accepted a negative signed message length\n");

    for (long long i = 0; i < (long long) sizeof knownrandombytes_r; ++i)
        knownrandombytes_r[i] = (unsigned char) i;
    knownrandombytes_pos = 0;
    secret(message, mlen);
    memcpy(sm, message, mlen);
    if (mldsa87_p384_sign(sm, &smlen, sm, mlen, sk) != 0 ||
        smlen != sizeof sm) {
        fail("mldsa87-p384 signing failed\n");
        return;
    }
    knownrandombytes_clear();
    crypto_hash_sha256(hash, sm + crypto_sign_mldsa87raw_BYTES,
                        crypto_sign_nistp384_BYTES);
    if (memcmp(hash, p384_signature_hash, sizeof hash) != 0)
        fail("mldsa87-p384 signature differs from the P-384 nonce vector\n");

    for (int i = 0; i < crypto_sign_mldsa87raw_PUBLICKEYBYTES; ++i)
        raw_pk[i] = pk[i];
    test_unhex(raw_pk + crypto_sign_mldsa87raw_PUBLICKEYBYTES, draft_p384_pk,
               crypto_sign_nistp384_PUBLICKEYBYTES);
    wirelen = test_mldsa87_codec(&pk_codec, offset, MLDSA_PUT, wire,
                                 sizeof wire, raw_pk, pk_codec.bytes);
    crypto_hash_sha256(hash, wire + 4, wirelen - 4);
    if (memcmp(hash, fingerprint, sizeof fingerprint) != 0)
        fail("mldsa87-p384 public key differs from the SSH draft example\n");
    test_sign_mldsa87_p384_draft(offset, raw_pk);
    wirelen = test_mldsa87_codec(&pk_codec, offset, MLDSA_PUT, wire,
                                 sizeof wire, pk, pk_codec.bytes);
    if (!test_mldsa87_codec(&pk_codec, offset, MLDSA_PARSE, raw_pk,
                            sizeof raw_pk, wire + 4, wirelen - 4) ||
        memcmp(raw_pk, pk, sizeof pk) != 0)
        fail("mldsa87-p384 public key wire round trip failed\n");
    long long point_prefix = wirelen - crypto_sign_nistp384_PUBLICKEYBYTES - 1;
    wire[point_prefix] = 2;
    if (test_mldsa87_codec(&pk_codec, offset, MLDSA_PARSE, raw_pk,
                           sizeof raw_pk, wire + 4, wirelen - 4))
        fail("mldsa87-p384 accepted a compressed point tag\n");
    wirelen = test_mldsa87_codec(&sig_codec, offset, MLDSA_PUT, wire,
                                 sizeof wire, sm, sig_codec.bytes);
    if (!test_mldsa87_codec(&sig_codec, offset, MLDSA_PARSE, raw_sig,
                            sizeof raw_sig, wire + 4, wirelen - 4) ||
        memcmp(raw_sig, sm, SIGNATURE_BYTES) != 0)
        fail("mldsa87-p384 signature wire round trip failed\n");
    if (test_mldsa87_codec(&sig_codec, offset, MLDSA_PARSE, raw_sig,
                           sizeof raw_sig, wire + 4, wirelen - 5))
        fail("mldsa87-p384 accepted a truncated SSH signature\n");
    /* The first mpint starts after the SSH strings and the ML-DSA signature. */
    long long r = 12 + sizeof sshcrypto_MLDSA87_P384_NAME - 1 +
                  crypto_sign_mldsa87raw_BYTES;
    wire[r + 4] |= 0x80;
    if (test_mldsa87_codec(&sig_codec, offset, MLDSA_PARSE, raw_sig,
                           sizeof raw_sig, wire + 4, wirelen - 4))
        fail("mldsa87-p384 accepted a negative ECDSA scalar\n");

    /* Verification receives the public SSH transcript. */
    public(sm + SIGNATURE_BYTES, mlen);
    if (mldsa87_p384_open(opened, &opened_len, sm, smlen, pk) != 0 ||
        opened_len != mlen) {
        fail("mldsa87-p384 verification failed\n");
        return;
    }
    public(message, mlen);
    public(opened, mlen);
    if (memcmp(opened, message, mlen) != 0)
        fail("mldsa87-p384 open changed the message\n");

    const long long offsets[] = {0, crypto_sign_mldsa87raw_BYTES,
                                 SIGNATURE_BYTES};
    const long long num_offsets = sizeof offsets / sizeof offsets[0];
    for (long long i = 0; i < num_offsets; ++i) {
        sm[offsets[i]] ^= 1;
        if (mldsa87_p384_open(opened, &opened_len, sm, smlen, pk) != -1 ||
            opened_len != 0)
            fail("mldsa87-p384 accepted a change at byte %lld\n", offsets[i]);
        sm[offsets[i]] ^= 1;
    }

    if (mldsa87_p384_open(sm, &opened_len, sm, smlen, pk) != 0 ||
        opened_len != mlen) {
        fail("mldsa87-p384 in-place open failed\n");
        return;
    }
    public(sm, mlen);
    if (memcmp(sm, message, mlen) != 0)
        fail("mldsa87-p384 in-place open changed the message\n");

    if (mldsa87_p384_sign(sm, &smlen, NULL, 0, sk) != 0 ||
        smlen != SIGNATURE_BYTES ||
        mldsa87_p384_open(sm, &opened_len, sm, smlen, pk) != 0 ||
        opened_len != 0)
        fail("mldsa87-p384 failed with an empty message\n");
}

static void test_mldsa87_p384_scalars(long long offset) {
    unsigned char sig[sshcrypto_MLDSA87_P384_BYTES] = {0};
    unsigned char parsed[sizeof sig], wire[sizeof sig + 128];
    long long len;

    /* r = 127, s = 128. Only s needs a leading sign byte. */
    sig[sizeof sig - crypto_sign_nistp384_BYTES / 2 - 1] = 0x7f;
    sig[sizeof sig - 1] = 0x80;
    len = test_mldsa87_codec(&sig_codec, offset, MLDSA_PUT, wire,
                             sizeof wire, sig, sizeof sig);
    if (!test_mldsa87_codec(&sig_codec, offset, MLDSA_PARSE, parsed,
                            sizeof parsed, wire + 4, len - 4) ||
        memcmp(parsed, sig, sizeof sig))
        fail("mldsa87-p384 short scalar round trip failed\n");

    /* Keep the blob length intact while changing the final mpint length. */
    wire[len - 3] = 3;
    if (test_mldsa87_codec(&sig_codec, offset, MLDSA_PARSE, parsed,
                           sizeof parsed, wire + 4, len - 4))
        fail("mldsa87-p384 accepted a truncated second scalar\n");
    wire[len - 3] = 2;
    wire[len - 1] = 0x7f;
    if (test_mldsa87_codec(&sig_codec, offset, MLDSA_PARSE, parsed,
                           sizeof parsed, wire + 4, len - 4))
        fail("mldsa87-p384 accepted a redundant sign byte\n");
}

static void test_sign_mldsa87_p384_impl(long long offset) {
    static const struct mldsa87_test test = {
        "mldsa87-p384",
        sshcrypto_MLDSA87_P384_PUBLICKEYBYTES,
        sshcrypto_MLDSA87_P384_SECRETKEYBYTES,
        sshcrypto_MLDSA87_P384_BYTES,
        0,
        mldsa87_p384_keypair,
        mldsa87_p384_sign,
        mldsa87_p384_open,
        {
            "e9c62fd68db08f74b5ae995dc886e8eee6d915285058f598421cc161a372a8ca",
            "faf03744a943bf2d0eb53b706433b8734fb5faba788f95f9136869d4f02faa1b",
            "5d487ca47c5270f43d7170c4b34ce4788b57316d093251886d058e883bbaa18a",
            "bdfb92ba5c38b570092cf1775cf450ff8291d6eb53bf7aee3efc1cf5b2941262",
        },
    };
    test_sign_mldsa87_p384_vector(offset);
    test_mldsa87_p384_scalars(offset);
    test_sign_mldsa87_impl(&test, offset);
}

static void test_sign_mldsa87_p384(void) {
    test_sign_mldsa87("mldsa87-p384", test_sign_mldsa87_p384_impl);
}
