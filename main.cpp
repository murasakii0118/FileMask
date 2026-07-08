#include <bits/stdc++.h>
#include <filesystem>
using namespace std;
namespace fs = std::filesystem;

// FileMask: no-encryption mode implementation (masks + header + CRC/MD5/SHA256 + insert/restore timestamp)
// Supports: inserting 60-byte header, applying mask types (0..57), computing CRC32/MD5/SHA256.

#pragma pack(push,1)
struct FMHeader {
    char magic[2]; // 'F','M'
    uint32_t timestamp; // 4 bytes
    uint8_t mask_type; // 1 byte
    uint8_t key_type; // 1 byte (bit flags per spec, e.g., 0x08 = AES-128)
    uint32_t crc_before; // 4 bytes
    uint32_t crc_after; // 4 bytes (after masking/encrypting)
    unsigned char md5[16];
    unsigned char sha256[32];
};
#pragma pack(pop)

// Global key state
static std::vector<unsigned char> g_key;
static bool g_has_key = false;
static int g_key_type = 0;
static bool g_recovery_mode = false;
static std::mt19937_64 g_rng((std::random_device())());

// 32字节密码源常量 (从0x02逐步加2增长到0x3E，再逐步递减回0x02)
static const unsigned char PASSWORD_SOURCE[32] = {
    0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0E, 0x10,
    0x12, 0x14, 0x16, 0x18, 0x1A, 0x1C, 0x1E, 0x20,
    0x22, 0x24, 0x26, 0x28, 0x2A, 0x2C, 0x2E, 0x30,
    0x32, 0x34, 0x36, 0x38, 0x3A, 0x3C, 0x3E, 0x3E
};

void make_password_source(unsigned char* dst) {
    memcpy(dst, PASSWORD_SOURCE, 32);
}

void position_swap(unsigned char* out) {
    swap(out[0],  out[31]);
    swap(out[2],  out[29]);
    swap(out[4],  out[27]);
    swap(out[6],  out[25]);
    swap(out[8],  out[23]);
    swap(out[10], out[21]);
    swap(out[12], out[19]);
    swap(out[14], out[17]);
    swap(out[15], out[16]);
}

void xor_with_md5(unsigned char* data, size_t len, const unsigned char md5[16]) {
    for (size_t i = 0; i < len; ++i) {
        data[i] ^= md5[i / 2];
    }
}

void bit_xor_with_source(unsigned char* data, size_t len, const unsigned char source[32]) {
    for (size_t i = 0; i < len * 8; ++i) {
        size_t byte_idx = i / 8;
        size_t bit_pos = i % 8;
        unsigned char mask = 1 << bit_pos;
        data[byte_idx] ^= (source[i % 32] & mask) ? mask : 0;
    }
}

// CRC32 (polynomial 0xEDB88320)
static uint32_t crc_table[256];
static bool crc_table_inited = false;
void init_crc_table(){
    if(crc_table_inited) return;
    for(uint32_t i=0;i<256;i++){
        uint32_t crc = i;
        for(int j=0;j<8;j++){
            if(crc & 1) crc = (crc >> 1) ^ 0xEDB88320u;
            else crc = crc >> 1;
        }
        crc_table[i]=crc;
    }
    crc_table_inited = true;
}
uint32_t crc32(const vector<unsigned char>& data){
    init_crc_table();
    uint32_t crc = 0xFFFFFFFFu;
    for(unsigned char b: data){
        crc = (crc >> 8) ^ crc_table[(crc ^ b) & 0xFF];
    }
    return crc ^ 0xFFFFFFFFu;
}

// Minimal MD5 implementation (public domain - adapted)
// NOTE: simplified implementation follows RFC1321

typedef uint32_t u32; typedef uint64_t u64;

u32 rol(u32 x, int n){ return (x << n) | (x >> (32-n)); }

void md5(const vector<unsigned char>& initial_msg, unsigned char digest[16]){
    // Constants
    static const u32 r[] = { 7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
        5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
        4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
        6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21 };
    static const u32 k[64] = {
        0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,
        0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,
        0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,
        0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,
        0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,
        0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,
        0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,
        0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391 };
    // Pre-processing
    vector<unsigned char> msg = initial_msg;
    u64 initial_len_bits = msg.size()*8ULL;
    // append '1' bit
    msg.push_back(0x80);
    // append zeros until length in bits ≡ 448 mod 512
    while((msg.size()*8)%512 != 448) msg.push_back(0);
    // append original length in bits little endian
    for(int i=0;i<8;i++) msg.push_back((unsigned char)(initial_len_bits >> (8*i)));
    // Initialize variables
    u32 a0 = 0x67452301;
    u32 b0 = 0xefcdab89;
    u32 c0 = 0x98badcfe;
    u32 d0 = 0x10325476;
    // Process in 512-bit chunks
    for(size_t offset=0; offset<msg.size(); offset += 64){
        u32 M[16];
        for(int i=0;i<16;i++){
            M[i] = (u32)msg[offset + i*4] | ((u32)msg[offset + i*4 +1] << 8) | ((u32)msg[offset + i*4+2] << 16) | ((u32)msg[offset + i*4+3] << 24);
        }
        u32 A = a0, B = b0, C = c0, D = d0;
        for(int i=0;i<64;i++){
            u32 F, g;
            if(i < 16){ F = (B & C) | ((~B) & D); g = i; }
            else if(i < 32){ F = (D & B) | ((~D) & C); g = (5*i + 1) % 16; }
            else if(i < 48){ F = B ^ C ^ D; g = (3*i + 5) % 16; }
            else { F = C ^ (B | (~D)); g = (7*i) % 16; }
            F = F + A + k[i] + M[g];
            A = D; D = C; C = B; B = B + rol(F, r[i]);
        }
        a0 += A; b0 += B; c0 += C; d0 += D;
    }
    // output
    auto put32 = [&](u32 x, unsigned char *out){
        out[0] = x & 0xFF; out[1] = (x>>8)&0xFF; out[2] = (x>>16)&0xFF; out[3] = (x>>24)&0xFF;
    };
    put32(a0, digest);
    put32(b0, digest+4);
    put32(c0, digest+8);
    put32(d0, digest+12);
}

// Minimal SHA256 implementation (public domain-ish, adapted)

#define Ch(x,y,z) ((x & y) ^ (~x & z))
#define Maj(x,y,z) ((x & y) ^ (x & z) ^ (y & z))
#define SHR(x,n) (x >> n)
#define ROTR(x,n) ((x >> n) | (x << (32-n)))
#define SIG0(x) (ROTR(x,2) ^ ROTR(x,13) ^ ROTR(x,22))
#define SIG1(x) (ROTR(x,6) ^ ROTR(x,11) ^ ROTR(x,25))
#define theta0(x) (ROTR(x,7) ^ ROTR(x,18) ^ SHR(x,3))
#define theta1(x) (ROTR(x,17) ^ ROTR(x,19) ^ SHR(x,10))

void sha256(const vector<unsigned char>& data, unsigned char digest[32]){
    static const u32 k[64] = {
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2 };
    // Pre-processing
    vector<unsigned char> msg = data;
    u64 bitlen = msg.size()*8ULL;
    msg.push_back(0x80);
    while((msg.size()*8)%512 != 448) msg.push_back(0);
    for(int i=0;i<8;i++) msg.push_back((unsigned char)(bitlen >> ((7-i)*8)));
    // Initial hash values
    u32 h[8] = {0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    for(size_t offset=0; offset<msg.size(); offset += 64){
        u32 w[64];
        for(int i=0;i<16;i++){
            w[i] = (u32)msg[offset + i*4] <<24 | (u32)msg[offset + i*4 +1] << 16 | (u32)msg[offset + i*4+2] << 8 | (u32)msg[offset + i*4+3];
        }
        for(int i=16;i<64;i++) w[i] = theta1(w[i-2]) + w[i-7] + theta0(w[i-15]) + w[i-16];
        u32 a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], hh=h[7];
        for(int i=0;i<64;i++){
            u32 T1 = hh + SIG1(e) + Ch(e,f,g) + k[i] + w[i];
            u32 T2 = SIG0(a) + Maj(a,b,c);
            hh = g; g = f; f = e; e = d + T1; d = c; c = b; b = a; a = T1 + T2;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
    }
    for(int i=0;i<8;i++){
        digest[i*4+0] = (h[i] >> 24) & 0xFF;
        digest[i*4+1] = (h[i] >> 16) & 0xFF;
        digest[i*4+2] = (h[i] >> 8) & 0xFF;
        digest[i*4+3] = (h[i] >> 0) & 0xFF;
    }
}

// Helpers for prime, fibonacci, perfect square
bool is_prime(size_t n){
    if(n < 2) return false;
    if(n%2==0) return (n==2);
    for(size_t i=3;i*i<=n;i+=2) if(n%i==0) return false;
    return true;
}

bool is_fibonacci(size_t n){
    // check if 5*n*n+4 or 5*n*n-4 is perfect square
    auto is_square = [](long long x){ long long r = (long long) llround(sqrt((double)x)); return r*r == x; };
    long long v1 = 5LL*(long long)n*(long long)n + 4;
    long long v2 = 5LL*(long long)n*(long long)n - 4;
    return is_square(v1) || is_square(v2);
}

bool is_perfect_square_index(size_t n){
    size_t r = (size_t)floor(sqrt((double)n));
    return r*r == n;
}

// Gray code transform
unsigned char gray(unsigned char x){ return x ^ (x>>1); }
// Inverse Gray: convert Gray code back to binary
unsigned char inverse_gray(unsigned char g){
    unsigned char mask = g >> 1;
    while(mask){
        g ^= mask;
        mask >>= 1;
    }
    return g;
}

// Byte bit manipulations
unsigned char reverse_bits(unsigned char b){
    unsigned char r=0;
    for(int i=0;i<8;i++) if(b & (1<<i)) r |= (1<<(7-i));
    return r;
}

// Byte rotate left by k
unsigned char rol_byte(unsigned char x, int k){ return (unsigned char)((x<<k) | (x>>(8-k))); }

void fill_from_timestamp(unsigned char* dst, size_t len, uint32_t ts){
    unsigned char ts_bytes[4];
    ts_bytes[0] = (unsigned char)(ts & 0xFF);
    ts_bytes[1] = (unsigned char)((ts >> 8) & 0xFF);
    ts_bytes[2] = (unsigned char)((ts >> 16) & 0xFF);
    ts_bytes[3] = (unsigned char)((ts >> 24) & 0xFF);
    for(size_t i = 0; i < len; ++i) dst[i] = ts_bytes[i % 4];
}

// Position reorder helpers for swap patterns
unsigned char permute_byte(unsigned char b, const int map[8]){
    unsigned char out = 0;
    for(int i=0;i<8;i++){
        int src = map[i];
        if(b & (1<<src)) out |= (1<<i);
    }
    return out;
}

// Apply mask in-place on data buffer
void apply_mask(vector<unsigned char>& data, int mask_type, uint32_t crc_before, const unsigned char md5[16], const unsigned char sha256[32]){
    size_t n = data.size();
    for(size_t i=0;i<n;i++){
        unsigned char &b = data[i];
        switch(mask_type){
            case 0: /*no*/ break;
            case 1: b ^= 0xFF; break;
            case 2: if((i%2)==0) b ^= 0xFF; break;
            case 3: if((i%2)==1) b ^= 0xFF; break;
            case 4: b ^= 0xF0; break;
            case 5: if((i%2)==0) b ^= 0xF0; break;
            case 6: if((i%2)==1) b ^= 0xF0; break;
            case 7: b ^= 0x0F; break;
            case 8: if((i%2)==0) b ^= 0x0F; break;
            case 9: if((i%2)==1) b ^= 0x0F; break;
            case 10: b ^= 0xAA; break;
            case 11: if((i%2)==0) b ^= 0xAA; break;
            case 12: if((i%2)==1) b ^= 0xAA; break;
            case 13: b ^= 0x55; break;
            case 14: if((i%2)==0) b ^= 0x55; break;
            case 15: if((i%2)==1) b ^= 0x55; break;
            case 16: if(is_prime(i)) b ^= 0xFF; break;
            case 17: if(is_prime(i)) b ^= 0xF0; break;
            case 18: if(is_prime(i)) b ^= 0x0F; break;
            case 19: if(is_prime(i)) b ^= 0xAA; break;
            case 20: if(is_prime(i)) b ^= 0x55; break;
            case 21: if(is_fibonacci(i)) b ^= 0xFF; break;
            case 22: if(is_fibonacci(i)) b ^= 0xF0; break;
            case 23: if(is_fibonacci(i)) b ^= 0x0F; break;
            case 24: if(is_fibonacci(i)) b ^= 0xAA; break;
            case 25: if(is_fibonacci(i)) b ^= 0x55; break;
            case 26: if(is_perfect_square_index(i)) b ^= 0xFF; break;
            case 27: if(is_perfect_square_index(i)) b ^= 0xF0; break;
            case 28: if(is_perfect_square_index(i)) b ^= 0x0F; break;
            case 29: if(is_perfect_square_index(i)) b ^= 0xAA; break;
            case 30: if(is_perfect_square_index(i)) b ^= 0x55; break;
            case 31: b = (unsigned char)(~b); break;
            case 32: if((i%2)==0) b = (unsigned char)(~b); break;
            case 33: if((i%2)==1) b = (unsigned char)(~b); break;
            case 34: if(is_prime(i)) b = (unsigned char)(~b); break;
            case 35: if(is_fibonacci(i)) b = (unsigned char)(~b); break;
            case 36: if(is_perfect_square_index(i)) b = (unsigned char)(~b); break;
            case 37: b = rol_byte(b,1); break;
            case 38: b = rol_byte(b,2); break;
            case 39: b = rol_byte(b,3); break;
            case 40: b = rol_byte(b,4); break;
            case 41: b = rol_byte(b,5); break;
            case 42: b = rol_byte(b,6); break;
            case 43: b = rol_byte(b,7); break;
            case 44: { // odd bits flip: mask 0x55 -> positions 0,2,4,6? description says odd bits -> example 00000000->01010101 so set pattern 0x55
                b ^= 0x55; break; }
            case 45: { b ^= 0xAA; break; }
            case 46: { // reverse bits
                b = reverse_bits(b); break; }
            case 47: { // permutation 0->0? mapping 06243517 given
                const int map[8] = {0,6,2,4,3,5,1,7}; b = permute_byte(b,map); break; }
            case 48: { const int map[8] = {7,1,5,3,4,2,6,0}; b = permute_byte(b,map); break; }
            case 49: { // xor with CRC
                unsigned char c = ((unsigned char*)&crc_before)[i%4]; b ^= c; break; }
            case 50: { // xor with MD5
                unsigned char c = md5[i%16]; b ^= c; break; }
            case 51: { unsigned char c = sha256[i%32]; b ^= c; break; }
            case 52: { b = gray(b); break; }
            case 53: { if((i%2)==0) b = gray(b); break; }
            case 54: { if((i%2)==1) b = gray(b); break; }
            case 55: { // swap first and last bytes? Description: 第0字节与最后一个字节位置发生交换
                // This is a per-buffer operation; handle outside per-byte loop
                break; }
            case 56: { // adjacent 2-byte swap: handled outside
                break; }
            case 57: { // adjacent 4-byte swap: handled outside
                break; }
            default:
                // reserved
                break;
        }
    }
    // Handle cross-byte operations 55/56/57 after per-byte loop
    if(mask_type == 55){ if(data.size()>=1) swap(data[0], data[data.size()-1]); }
    if(mask_type == 56){ // adjacent 2-byte swap: 12 34 56 -> 21 43 65 (in-place, preserve size)
        size_t len = data.size();
        for(size_t i=0;i+1<len;i+=2){ swap(data[i], data[i+1]); }
    }
    if(mask_type == 57){ // adjacent 4-byte swap (in-place): reverse bytes inside each 4-byte group, preserve size
        size_t len = data.size();
        for(size_t i=0;i<len;i+=4){
            size_t remain = std::min((size_t)4, len - i);
            // reverse only the available bytes
            for(size_t j=0;j<remain/2;j++){
                swap(data[i+j], data[i + (remain - 1 - j)]);
            }
        }
    }
}

// Reverse mask (apply same function since many operations are self-inverse; for non-inverse operations ordering may matter)
void reverse_mask(vector<unsigned char>& data, int mask_type, uint32_t crc_before, const unsigned char md5[16], const unsigned char sha256[32]){
    // For most XOR/bit ops, applying same op reverses; for rotations, inverse is rotate opposite
    size_t n = data.size();
    if(mask_type == 55){ if(data.size()>=1) swap(data[0], data[data.size()-1]); return; }
    if(mask_type == 56){ // reversing the adjacent 2-byte swap: in-place swap pairs to invert
        size_t len = data.size();
        for(size_t i=0;i+1<len;i+=2) swap(data[i], data[i+1]);
        return;
    }
    if(mask_type == 57){ // invert of 4-byte reversed: reverse bytes inside each available group
        size_t len = data.size();
        for(size_t i=0;i<len;i+=4){
            size_t remain = std::min((size_t)4, len - i);
            for(size_t j=0;j<remain/2;j++){
                swap(data[i+j], data[i + (remain - 1 - j)]);
            }
        }
        return;
    }
    // For others, many ops are self-inverse (XOR, NOT), but rotations must be reversed by opposite rotation
    for(size_t i=0;i<n;i++){
        unsigned char &b = data[i];
        switch(mask_type){
            case 1: b ^= 0xFF; break;
            case 2: if((i%2)==0) b ^= 0xFF; break;
            case 3: if((i%2)==1) b ^= 0xFF; break;
            case 4: b ^= 0xF0; break;
            case 5: if((i%2)==0) b ^= 0xF0; break;
            case 6: if((i%2)==1) b ^= 0xF0; break;
            case 7: b ^= 0x0F; break;
            case 8: if((i%2)==0) b ^= 0x0F; break;
            case 9: if((i%2)==1) b ^= 0x0F; break;
            case 10: b ^= 0xAA; break;
            case 11: if((i%2)==0) b ^= 0xAA; break;
            case 12: if((i%2)==1) b ^= 0xAA; break;
            case 13: b ^= 0x55; break;
            case 14: if((i%2)==0) b ^= 0x55; break;
            case 15: if((i%2)==1) b ^= 0x55; break;
            case 16: if(is_prime(i)) b ^= 0xFF; break;
            case 17: if(is_prime(i)) b ^= 0xF0; break;
            case 18: if(is_prime(i)) b ^= 0x0F; break;
            case 19: if(is_prime(i)) b ^= 0xAA; break;
            case 20: if(is_prime(i)) b ^= 0x55; break;
            case 21: if(is_fibonacci(i)) b ^= 0xFF; break;
            case 22: if(is_fibonacci(i)) b ^= 0xF0; break;
            case 23: if(is_fibonacci(i)) b ^= 0x0F; break;
            case 24: if(is_fibonacci(i)) b ^= 0xAA; break;
            case 25: if(is_fibonacci(i)) b ^= 0x55; break;
            case 26: if(is_perfect_square_index(i)) b ^= 0xFF; break;
            case 27: if(is_perfect_square_index(i)) b ^= 0xF0; break;
            case 28: if(is_perfect_square_index(i)) b ^= 0x0F; break;
            case 29: if(is_perfect_square_index(i)) b ^= 0xAA; break;
            case 30: if(is_perfect_square_index(i)) b ^= 0x55; break;
            case 31: b = (unsigned char)(~b); break;
            case 32: if((i%2)==0) b = (unsigned char)(~b); break;
            case 33: if((i%2)==1) b = (unsigned char)(~b); break;
            case 34: if(is_prime(i)) b = (unsigned char)(~b); break;
            case 35: if(is_fibonacci(i)) b = (unsigned char)(~b); break;
            case 36: if(is_perfect_square_index(i)) b = (unsigned char)(~b); break;
            case 37: b = rol_byte(b,7); break; // inverse of left1 is left7
            case 38: b = rol_byte(b,6); break;
            case 39: b = rol_byte(b,5); break;
            case 40: b = rol_byte(b,4); break;
            case 41: b = rol_byte(b,3); break;
            case 42: b = rol_byte(b,2); break;
            case 43: b = rol_byte(b,1); break;
            case 44: b ^= 0x55; break;
            case 45: b ^= 0xAA; break;
            case 46: b = reverse_bits(b); break; // reverse is self-inverse
            case 47: { const int map[8] = {0,6,2,4,3,5,1,7}; b = permute_byte(b,map); break; }
            case 48: { const int map[8] = {7,1,5,3,4,2,6,0}; b = permute_byte(b,map); break; }
            case 49: { unsigned char c = ((unsigned char*)&crc_before)[i%4]; b ^= c; break; }
            case 50: { unsigned char c = md5[i%16]; b ^= c; break; }
            case 51: { unsigned char c = sha256[i%32]; b ^= c; break; }
            case 52: { b = inverse_gray(b); break; }
            case 53: { if((i%2)==0) b = inverse_gray(b); break; }
            case 54: { if((i%2)==1) b = inverse_gray(b); break; }
            default: break;
        }
    }
}

void print_hex(const unsigned char* buf, size_t len){
    ios old(nullptr); old.copyfmt(cout);
    cout<<hex<<setfill('0');
    for(size_t i=0;i<len;i++) cout<<setw(2)<<(int)buf[i];
    cout<<endl;
    cout.copyfmt(old);
}

// --- AES-128 implementation (tiny AES style) ---

static const unsigned char sbox[256] = {
  // 256 values
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16 };

static const unsigned char Rcon[11] = {0x00,0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1B,0x36};

void KeyExpansion(const unsigned char key[16], unsigned char RoundKey[176]){
    unsigned i,j; unsigned char temp[4];
    for(i=0;i<16;i++) RoundKey[i]=key[i];
    for(i=16;i<176;i+=4){
        for(j=0;j<4;j++) temp[j]=RoundKey[(i-4)+j];
        if(i%16==0){
            unsigned char t = temp[0];
            temp[0]=sbox[temp[1]]^Rcon[i/16];
            temp[1]=sbox[temp[2]];
            temp[2]=sbox[temp[3]];
            temp[3]=sbox[t];
        }
        RoundKey[i+0]=RoundKey[i-16+0]^temp[0];
        RoundKey[i+1]=RoundKey[i-16+1]^temp[1];
        RoundKey[i+2]=RoundKey[i-16+2]^temp[2];
        RoundKey[i+3]=RoundKey[i-16+3]^temp[3];
    }
}

void SubBytes(unsigned char state[16]){ for(int i=0;i<16;i++) state[i]=sbox[state[i]]; }
void ShiftRows(unsigned char state[16]){
    unsigned char tmp[16];
    tmp[0]=state[0]; tmp[1]=state[5]; tmp[2]=state[10]; tmp[3]=state[15];
    tmp[4]=state[4]; tmp[5]=state[9]; tmp[6]=state[14]; tmp[7]=state[3];
    tmp[8]=state[8]; tmp[9]=state[13]; tmp[10]=state[2]; tmp[11]=state[7];
    tmp[12]=state[12]; tmp[13]=state[1]; tmp[14]=state[6]; tmp[15]=state[11];
    memcpy(state,tmp,16);
}
unsigned char xtime(unsigned char x){ return (unsigned char)((x<<1) ^ (((x>>7) & 1) * 0x1B)); }
void MixColumns(unsigned char state[16]){
    for(int i=0;i<4;i++){
        int idx=i*4;
        unsigned char a0=state[idx+0], a1=state[idx+1], a2=state[idx+2], a3=state[idx+3];
        // simpler implementation common in tiny-AES
        unsigned char t = a0 ^ a1 ^ a2 ^ a3;
        state[idx+0] = a0 ^ t ^ xtime(a0 ^ a1);
        state[idx+1] = a1 ^ t ^ xtime(a1 ^ a2);
        state[idx+2] = a2 ^ t ^ xtime(a2 ^ a3);
        state[idx+3] = a3 ^ t ^ xtime(a3 ^ a0);
    }
}

void AddRoundKey(unsigned char state[16], const unsigned char RoundKey[176], int round){
    for(int i=0;i<16;i++) state[i] ^= RoundKey[round*16 + i];
}

void Cipher(unsigned char in[16], unsigned char out[16], const unsigned char RoundKey[176]){
    unsigned char state[16]; memcpy(state,in,16);
    AddRoundKey(state, RoundKey, 0);
    for(int round=1; round<=9; round++){
        SubBytes(state);
        ShiftRows(state);
        MixColumns(state);
        AddRoundKey(state, RoundKey, round);
    }
    SubBytes(state);
    ShiftRows(state);
    AddRoundKey(state, RoundKey, 10);
    memcpy(out,state,16);
}

void AES128_ECB_encrypt(const unsigned char* input, const unsigned char* key, unsigned char *output){
    unsigned char RoundKey[176]; KeyExpansion(key, RoundKey);
    Cipher((unsigned char*)input, output, RoundKey);
}

static const unsigned char inv_sbox[256] = {
  0x52,0x09,0x6A,0xD5,0x30,0x36,0xA5,0x38,0xBF,0x40,0xA3,0x9E,0x81,0xF3,0xD7,0xFB,
  0x7C,0xE3,0x39,0x82,0x9B,0x2F,0xFF,0x87,0x34,0x8E,0x43,0x44,0xC4,0xDE,0xE9,0xCB,
  0x54,0x7B,0x94,0x32,0xA6,0xC2,0x23,0x3D,0xEE,0x4C,0x95,0x0B,0x42,0xFA,0xC3,0x4E,
  0x08,0x2E,0xA1,0x66,0x28,0xD9,0x24,0xB2,0x76,0x5B,0xA2,0x49,0x6D,0x8B,0xD1,0x25,
  0x72,0xF8,0xF6,0x64,0x86,0x68,0x98,0x16,0xD4,0xA4,0x5C,0xCC,0x5D,0x65,0xB6,0x92,
  0x6C,0x70,0x48,0x50,0xFD,0xED,0xB9,0xDA,0x5E,0x15,0x46,0x57,0xA7,0x8D,0x9D,0x84,
  0x90,0xD8,0xAB,0x00,0x8C,0xBC,0xD3,0x0A,0xF7,0xE4,0x58,0x05,0xB8,0xB3,0x45,0x06,
  0xD0,0x2C,0x1E,0x8F,0xCA,0x3F,0x0F,0x02,0xC1,0xAF,0xBD,0x03,0x01,0x13,0x8A,0x6B,
  0x3A,0x91,0x11,0x41,0x4F,0x67,0xDC,0xEA,0x97,0xF2,0xCF,0xCE,0xF0,0xB4,0xE6,0x73,
  0x96,0xAC,0x74,0x22,0xE7,0xAD,0x35,0x85,0xE2,0xF9,0x37,0xE8,0x1C,0x75,0xDF,0x6E,
  0x47,0xF1,0x1A,0x71,0x1D,0x29,0xC5,0x89,0x6F,0xB7,0x62,0x0E,0xAA,0x18,0xBE,0x1B,
  0xFC,0x56,0x3E,0x4B,0xC6,0xD2,0x79,0x20,0x9A,0xDB,0xC0,0xFE,0x78,0xCD,0x5A,0xF4,
  0x1F,0xDD,0xA8,0x33,0x88,0x07,0xC7,0x31,0xB1,0x12,0x10,0x59,0x27,0x80,0xEC,0x5F,
  0x60,0x51,0x7F,0xA9,0x19,0xB5,0x4A,0x0D,0x2D,0xE5,0x7A,0x9F,0x93,0xC9,0x9C,0xEF,
  0xA0,0xE0,0x3B,0x4D,0xAE,0x2A,0xF5,0xB0,0xC8,0xEB,0xBB,0x3C,0x83,0x53,0x99,0x61,
  0x17,0x2B,0x04,0x7E,0xBA,0x77,0xD6,0x26,0xE1,0x69,0x14,0x63,0x55,0x21,0x0C,0x7D };

void AES128_CBC_encrypt(const vector<unsigned char>& in, const unsigned char key[16], const unsigned char iv[16], vector<unsigned char>& out){
    out.clear();
    size_t len = in.size();
    // PKCS7 padding
    size_t pad = 16 - (len % 16);
    vector<unsigned char> buf(in);
    buf.resize(len + pad, (unsigned char)pad);
    unsigned char prev[16]; memcpy(prev, iv, 16);
    unsigned char block_in[16], block_out[16];
    for(size_t i=0;i<buf.size(); i+=16){
        for(int j=0;j<16;j++) block_in[j] = buf[i+j] ^ prev[j];
        AES128_ECB_encrypt(block_in, key, block_out);
        out.insert(out.end(), block_out, block_out+16);
        memcpy(prev, block_out, 16);
    }
}


void InvSubBytes(unsigned char state[16]){ for(int i=0;i<16;i++) state[i]=inv_sbox[state[i]]; }
void InvShiftRows(unsigned char state[16]){
    unsigned char tmp[16];
    tmp[0]=state[0]; tmp[1]=state[13]; tmp[2]=state[10]; tmp[3]=state[7];
    tmp[4]=state[4]; tmp[5]=state[1]; tmp[6]=state[14]; tmp[7]=state[11];
    tmp[8]=state[8]; tmp[9]=state[5]; tmp[10]=state[2]; tmp[11]=state[15];
    tmp[12]=state[12]; tmp[13]=state[9]; tmp[14]=state[6]; tmp[15]=state[3];
    memcpy(state,tmp,16);
}

unsigned char mul(unsigned char a, unsigned char b){
    unsigned char res = 0;
    for(int i=0;i<8;i++){
        if(b & 1) res ^= a;
        unsigned char hi = a & 0x80;
        a <<= 1;
        if(hi) a ^= 0x1B;
        b >>= 1;
    }
    return res;
}

void InvMixColumns(unsigned char state[16]){
    for(int i=0;i<4;i++){
        int idx = i*4;
        unsigned char a0=state[idx+0], a1=state[idx+1], a2=state[idx+2], a3=state[idx+3];
        state[idx+0] = (unsigned char)(mul(a0,0x0e) ^ mul(a1,0x0b) ^ mul(a2,0x0d) ^ mul(a3,0x09));
        state[idx+1] = (unsigned char)(mul(a0,0x09) ^ mul(a1,0x0e) ^ mul(a2,0x0b) ^ mul(a3,0x0d));
        state[idx+2] = (unsigned char)(mul(a0,0x0d) ^ mul(a1,0x09) ^ mul(a2,0x0e) ^ mul(a3,0x0b));
        state[idx+3] = (unsigned char)(mul(a0,0x0b) ^ mul(a1,0x0d) ^ mul(a2,0x09) ^ mul(a3,0x0e));
    }
}

void InvCipher(unsigned char in[16], unsigned char out[16], const unsigned char RoundKey[176]){
    unsigned char state[16]; memcpy(state,in,16);
    AddRoundKey(state, RoundKey, 10);
    for(int round=9; round>=1; round--){
        InvShiftRows(state);
        InvSubBytes(state);
        AddRoundKey(state, RoundKey, round);
        InvMixColumns(state);
    }
    InvShiftRows(state);
    InvSubBytes(state);
    AddRoundKey(state, RoundKey, 0);
    memcpy(out,state,16);
}

void AES128_ECB_decrypt(const unsigned char* input, const unsigned char* key, unsigned char *output){
    unsigned char RoundKey[176]; KeyExpansion(key, RoundKey);
    InvCipher((unsigned char*)input, output, RoundKey);
}

void AES128_CBC_decrypt(const vector<unsigned char>& in, const unsigned char key[16], const unsigned char iv[16], vector<unsigned char>& out){
    out.clear();
    if(in.size()%16 != 0) return; // invalid
    unsigned char prev[16]; memcpy(prev, iv, 16);
    unsigned char block_out[16], tmp_in[16];
    for(size_t i=0;i<in.size(); i+=16){
        memcpy(tmp_in, &in[i],16);
        AES128_ECB_decrypt(tmp_in, key, block_out);
        unsigned char plain[16];
        for(int j=0;j<16;j++) plain[j] = block_out[j] ^ prev[j];
        out.insert(out.end(), plain, plain+16);
    memcpy(prev, tmp_in, 16);
    }
    // remove PKCS7 padding
    if(!out.empty()){
        unsigned char pad = out.back();
        if(pad >=1 && pad <=16){
            bool ok=true; size_t n = out.size();
            for(size_t i=0;i<pad;i++) if(out[n-1-i] != pad) { ok=false; break; }
            if(ok) out.resize(n - pad);
        }
    }
}

// --- 3DES-168 implementation ---

static const unsigned char DES_SBOX[8][64] = {
    {14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7,
     0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,
     4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0,
     15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13},
    {15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10,
     3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,
     0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15,
     13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9},
    {10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8,
     13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,
     13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7,
     1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12},
    {7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15,
     13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,
     10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4,
     3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14},
    {2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9,
     14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,
     4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14,
     11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3},
    {12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11,
     10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,
     9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6,
     4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13},
    {4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1,
     13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,
     1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2,
     6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12},
    {13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7,
     1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,
     7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8,
     2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11}
};

static const unsigned char DES_IP[64] = {
    58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,
    62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,
    57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,
    61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7
};

static const unsigned char DES_IP_INV[64] = {
    40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,
    38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,
    36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,
    34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25
};

static const unsigned char DES_E[48] = {
    32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,
    12,13,14,15,16,17,16,17,18,19,20,21,20,21,22,23,24,25,
    24,25,26,27,28,29,28,29,30,31,32,1
};

static const unsigned char DES_P[32] = {
    16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,
    2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25
};

static const unsigned char DES_SHIFT[16] = {1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1};

static const unsigned char DES_PC1[56] = {
    57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,
    59,51,43,35,27,19,11,3,60,52,44,36,63,55,47,39,
    31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,
    29,21,13,5,28,20,12,4
};

static const unsigned char DES_PC2[48] = {
    14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,
    26,8,16,7,27,20,13,2,41,52,31,37,47,55,30,40,
    51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32
};

static uint64_t des_bit_select(uint64_t x, const unsigned char* table, int len) {
    uint64_t result = 0;
    for (int i = 0; i < len; ++i) {
        int pos = table[i] - 1;
        result |= ((x >> (63 - pos)) & 1) << (len - 1 - i);
    }
    return result;
}

static uint32_t des_sbox(uint64_t x) {
    uint32_t result = 0;
    for (int i = 0; i < 8; ++i) {
        int row = ((x >> (42 - 6*i)) & 0x20) | ((x >> (37 - 6*i)) & 0x01);
        int col = (x >> (38 - 6*i)) & 0x0F;
        result |= DES_SBOX[i][row * 16 + col] << (28 - 4*i);
    }
    return result;
}

void DES_generate_keys(const unsigned char key[8], uint64_t keys[16]) {
    uint64_t k = 0;
    for (int i = 0; i < 8; ++i) k = (k << 8) | key[i];
    
    uint64_t pc1 = des_bit_select(k, DES_PC1, 56);
    uint32_t left = pc1 >> 28;
    uint32_t right = pc1 & 0x0FFFFFFF;
    
    for (int round = 0; round < 16; ++round) {
        int shift = DES_SHIFT[round];
        left = ((left << shift) | (left >> (28 - shift))) & 0x0FFFFFFF;
        right = ((right << shift) | (right >> (28 - shift))) & 0x0FFFFFFF;
        
        uint64_t combined = ((uint64_t)left << 28) | right;
        keys[round] = des_bit_select(combined, DES_PC2, 48);
    }
}

void DES_ECB_encrypt(const unsigned char* in, const unsigned char* key, unsigned char* out) {
    uint64_t keys[16];
    DES_generate_keys(key, keys);
    
    uint64_t block = 0;
    for (int i = 0; i < 8; ++i) block = (block << 8) | in[i];
    
    block = des_bit_select(block, DES_IP, 64);
    uint32_t L = block >> 32;
    uint32_t R = block & 0xFFFFFFFF;
    
    for (int round = 0; round < 16; ++round) {
        uint64_t expanded = des_bit_select(R, DES_E, 48);
        uint64_t xored = expanded ^ keys[round];
        uint32_t substituted = des_sbox(xored);
        uint32_t permuted = des_bit_select(substituted, DES_P, 32);
        
        uint32_t temp = L ^ permuted;
        L = R;
        R = temp;
    }
    
    uint64_t result = ((uint64_t)R << 32) | L;
    result = des_bit_select(result, DES_IP_INV, 64);
    
    for (int i = 0; i < 8; ++i) out[i] = (result >> (56 - 8*i)) & 0xFF;
}

void DES_ECB_decrypt(const unsigned char* in, const unsigned char* key, unsigned char* out) {
    uint64_t keys[16];
    DES_generate_keys(key, keys);
    
    uint64_t block = 0;
    for (int i = 0; i < 8; ++i) block = (block << 8) | in[i];
    
    block = des_bit_select(block, DES_IP, 64);
    uint32_t L = block >> 32;
    uint32_t R = block & 0xFFFFFFFF;
    
    for (int round = 15; round >= 0; --round) {
        uint64_t expanded = des_bit_select(R, DES_E, 48);
        uint64_t xored = expanded ^ keys[round];
        uint32_t substituted = des_sbox(xored);
        uint32_t permuted = des_bit_select(substituted, DES_P, 32);
        
        uint32_t temp = L ^ permuted;
        L = R;
        R = temp;
    }
    
    uint64_t result = ((uint64_t)R << 32) | L;
    result = des_bit_select(result, DES_IP_INV, 64);
    
    for (int i = 0; i < 8; ++i) out[i] = (result >> (56 - 8*i)) & 0xFF;
}

void DES3_ECB_encrypt(const unsigned char* in, const unsigned char* key, unsigned char* out) {
    unsigned char temp[8];
    DES_ECB_encrypt(in, key, temp);
    DES_ECB_decrypt(temp, key + 8, out);
    DES_ECB_encrypt(out, key + 16, temp);
    memcpy(out, temp, 8);
}

void DES3_ECB_decrypt(const unsigned char* in, const unsigned char* key, unsigned char* out) {
    unsigned char temp[8];
    DES_ECB_decrypt(in, key + 16, temp);
    DES_ECB_encrypt(temp, key + 8, out);
    DES_ECB_decrypt(out, key, temp);
    memcpy(out, temp, 8);
}

void DES3_CBC_encrypt(const vector<unsigned char>& in, const unsigned char key[24], const unsigned char iv[8], vector<unsigned char>& out) {
    out.clear();
    size_t len = in.size();
    size_t pad = 8 - (len % 8);
    vector<unsigned char> buf(in);
    buf.resize(len + pad, (unsigned char)pad);
    
    unsigned char prev[8];
    memcpy(prev, iv, 8);
    unsigned char block_in[8], block_out[8];
    
    for (size_t i = 0; i < buf.size(); i += 8) {
        for (int j = 0; j < 8; ++j) {
            block_in[j] = buf[i + j] ^ prev[j];
        }
        DES3_ECB_encrypt(block_in, key, block_out);
        out.insert(out.end(), block_out, block_out + 8);
        memcpy(prev, block_out, 8);
    }
}

void DES3_CBC_decrypt(const vector<unsigned char>& in, const unsigned char key[24], const unsigned char iv[8], vector<unsigned char>& out) {
    out.clear();
    if (in.size() % 8 != 0) return;
    
    unsigned char prev[8];
    memcpy(prev, iv, 8);
    unsigned char block_out[8], tmp_in[8];
    
    for (size_t i = 0; i < in.size(); i += 8) {
        memcpy(tmp_in, &in[i], 8);
        DES3_ECB_decrypt(tmp_in, key, block_out);
        
        unsigned char plain[8];
        for (int j = 0; j < 8; ++j) {
            plain[j] = block_out[j] ^ prev[j];
        }
        out.insert(out.end(), plain, plain + 8);
        memcpy(prev, tmp_in, 8);
    }
    
    if (!out.empty()) {
        unsigned char pad = out.back();
        if (pad >= 1 && pad <= 8) {
            bool ok = true;
            size_t n = out.size();
            for (size_t i = 0; i < pad; ++i) {
                if (out[n - 1 - i] != pad) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                out.resize(n - pad);
            }
        }
    }
}

// --- RC6-256 implementation ---

#define RC6_ROUNDS 20
#define RC6_W 32
#define RC6_LOGW 5

uint32_t rc6_rol(uint32_t x, uint32_t y) {
    return (x << (y & (RC6_W - 1))) | (x >> (RC6_W - (y & (RC6_W - 1))));
}

uint32_t rc6_ror(uint32_t x, uint32_t y) {
    return (x >> (y & (RC6_W - 1))) | (x << (RC6_W - (y & (RC6_W - 1))));
}

void RC6_key_expand(const unsigned char* key, uint32_t S[2 * RC6_ROUNDS + 4]) {
    const uint32_t P32 = 0xB7E15163;
    const uint32_t Q32 = 0x9E3779B9;
    
    int c = 8;
    uint32_t L[8];
    
    for (int i = 0; i < 8; ++i) {
        L[i] = ((uint32_t)key[i * 4] << 24) | ((uint32_t)key[i * 4 + 1] << 16) | 
               ((uint32_t)key[i * 4 + 2] << 8) | (uint32_t)key[i * 4 + 3];
    }
    
    S[0] = P32;
    for (int i = 1; i < 2 * RC6_ROUNDS + 4; ++i) {
        S[i] = S[i - 1] + Q32;
    }
    
    uint32_t A = 0, B = 0;
    int i = 0, j = 0;
    
    for (int k = 0; k < 3 * (2 * RC6_ROUNDS + 4); ++k) {
        S[i] = rc6_rol(S[i] + A + B, 3);
        A = S[i];
        L[j] = rc6_rol(L[j] + A + B, A + B);
        B = L[j];
        i = (i + 1) % (RC6_ROUNDS + 4);
        j = (j + 1) % c;
    }
}

void RC6_ECB_encrypt(const unsigned char* in, const unsigned char* key, unsigned char* out) {
    uint32_t S[2 * RC6_ROUNDS + 4];
    uint32_t A, B, C, D, t, u;
    
    RC6_key_expand(key, S);
    
    A = ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) | ((uint32_t)in[2] << 8) | (uint32_t)in[3];
    B = ((uint32_t)in[4] << 24) | ((uint32_t)in[5] << 16) | ((uint32_t)in[6] << 8) | (uint32_t)in[7];
    C = ((uint32_t)in[8] << 24) | ((uint32_t)in[9] << 16) | ((uint32_t)in[10] << 8) | (uint32_t)in[11];
    D = ((uint32_t)in[12] << 24) | ((uint32_t)in[13] << 16) | ((uint32_t)in[14] << 8) | (uint32_t)in[15];
    
    B += S[0];
    D += S[1];
    
    for (int i = 1; i <= RC6_ROUNDS; ++i) {
        t = rc6_rol(B * (2 * B + 1), RC6_LOGW);
        u = rc6_rol(D * (2 * D + 1), RC6_LOGW);
        A = rc6_rol(A ^ t, u) + S[2 * i];
        C = rc6_rol(C ^ u, t) + S[2 * i + 1];
        uint32_t temp = A; A = B; B = C; C = D; D = temp;
    }
    
    A += S[2 * RC6_ROUNDS + 2];
    C += S[2 * RC6_ROUNDS + 3];
    
    out[0] = (A >> 24) & 0xFF; out[1] = (A >> 16) & 0xFF; out[2] = (A >> 8) & 0xFF; out[3] = A & 0xFF;
    out[4] = (B >> 24) & 0xFF; out[5] = (B >> 16) & 0xFF; out[6] = (B >> 8) & 0xFF; out[7] = B & 0xFF;
    out[8] = (C >> 24) & 0xFF; out[9] = (C >> 16) & 0xFF; out[10] = (C >> 8) & 0xFF; out[11] = C & 0xFF;
    out[12] = (D >> 24) & 0xFF; out[13] = (D >> 16) & 0xFF; out[14] = (D >> 8) & 0xFF; out[15] = D & 0xFF;
}

void RC6_ECB_decrypt(const unsigned char* in, const unsigned char* key, unsigned char* out) {
    uint32_t S[2 * RC6_ROUNDS + 4];
    uint32_t A, B, C, D, t, u;
    
    RC6_key_expand(key, S);
    
    A = ((uint32_t)in[0] << 24) | ((uint32_t)in[1] << 16) | ((uint32_t)in[2] << 8) | (uint32_t)in[3];
    B = ((uint32_t)in[4] << 24) | ((uint32_t)in[5] << 16) | ((uint32_t)in[6] << 8) | (uint32_t)in[7];
    C = ((uint32_t)in[8] << 24) | ((uint32_t)in[9] << 16) | ((uint32_t)in[10] << 8) | (uint32_t)in[11];
    D = ((uint32_t)in[12] << 24) | ((uint32_t)in[13] << 16) | ((uint32_t)in[14] << 8) | (uint32_t)in[15];
    
    C -= S[2 * RC6_ROUNDS + 3];
    A -= S[2 * RC6_ROUNDS + 2];
    
    for (int i = RC6_ROUNDS; i >= 1; --i) {
        uint32_t temp = D; D = C; C = B; B = A; A = temp;
        u = rc6_rol(D * (2 * D + 1), RC6_LOGW);
        t = rc6_rol(B * (2 * B + 1), RC6_LOGW);
        C = rc6_ror(C - S[2 * i + 1], t) ^ u;
        A = rc6_ror(A - S[2 * i], u) ^ t;
    }
    
    D -= S[1];
    B -= S[0];
    
    out[0] = (A >> 24) & 0xFF; out[1] = (A >> 16) & 0xFF; out[2] = (A >> 8) & 0xFF; out[3] = A & 0xFF;
    out[4] = (B >> 24) & 0xFF; out[5] = (B >> 16) & 0xFF; out[6] = (B >> 8) & 0xFF; out[7] = B & 0xFF;
    out[8] = (C >> 24) & 0xFF; out[9] = (C >> 16) & 0xFF; out[10] = (C >> 8) & 0xFF; out[11] = C & 0xFF;
    out[12] = (D >> 24) & 0xFF; out[13] = (D >> 16) & 0xFF; out[14] = (D >> 8) & 0xFF; out[15] = D & 0xFF;
}

void RC6_ECB_encrypt_buffer(const vector<unsigned char>& in, const unsigned char key[32], vector<unsigned char>& out) {
    out.clear();
    size_t len = in.size();
    size_t pad = 16 - (len % 16);
    vector<unsigned char> buf(in);
    buf.resize(len + pad, (unsigned char)pad);
    
    unsigned char block_out[16];
    for (size_t i = 0; i < buf.size(); i += 16) {
        RC6_ECB_encrypt(&buf[i], key, block_out);
        out.insert(out.end(), block_out, block_out + 16);
    }
}

void RC6_ECB_decrypt_buffer(const vector<unsigned char>& in, const unsigned char key[32], vector<unsigned char>& out) {
    out.clear();
    if (in.size() % 16 != 0) return;
    
    unsigned char block_out[16];
    for (size_t i = 0; i < in.size(); i += 16) {
        RC6_ECB_decrypt(&in[i], key, block_out);
        out.insert(out.end(), block_out, block_out + 16);
    }
    
    if (!out.empty()) {
        unsigned char pad = out.back();
        if (pad >= 1 && pad <= 16) {
            bool ok = true;
            size_t n = out.size();
            for (size_t i = 0; i < pad; ++i) {
                if (out[n - 1 - i] != pad) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                out.resize(n - pad);
            }
        }
    }
}

// --- ChaCha20 implementation ---

#define CHACHA20_ROUNDS 20

void chacha20_block(uint32_t state[16], uint32_t output[16]) {
    for (int i = 0; i < 16; ++i) output[i] = state[i];
    
    for (int round = 0; round < CHACHA20_ROUNDS; round += 2) {
        output[0] += output[4]; output[12] = rc6_rol(output[12] ^ output[0], 16);
        output[1] += output[5]; output[13] = rc6_rol(output[13] ^ output[1], 16);
        output[2] += output[6]; output[14] = rc6_rol(output[14] ^ output[2], 16);
        output[3] += output[7]; output[15] = rc6_rol(output[15] ^ output[3], 16);
        
        output[8] += output[12]; output[4] = rc6_rol(output[4] ^ output[8], 12);
        output[9] += output[13]; output[5] = rc6_rol(output[5] ^ output[9], 12);
        output[10] += output[14]; output[6] = rc6_rol(output[6] ^ output[10], 12);
        output[11] += output[15]; output[7] = rc6_rol(output[7] ^ output[11], 12);
        
        output[0] += output[4]; output[12] = rc6_rol(output[12] ^ output[0], 8);
        output[1] += output[5]; output[13] = rc6_rol(output[13] ^ output[1], 8);
        output[2] += output[6]; output[14] = rc6_rol(output[14] ^ output[2], 8);
        output[3] += output[7]; output[15] = rc6_rol(output[15] ^ output[3], 8);
        
        output[8] += output[12]; output[4] = rc6_rol(output[4] ^ output[8], 7);
        output[9] += output[13]; output[5] = rc6_rol(output[5] ^ output[9], 7);
        output[10] += output[14]; output[6] = rc6_rol(output[6] ^ output[10], 7);
        output[11] += output[15]; output[7] = rc6_rol(output[7] ^ output[11], 7);
    }
    
    for (int i = 0; i < 16; ++i) output[i] += state[i];
}

void chacha20_encrypt(const vector<unsigned char>& in, const unsigned char key[32], const unsigned char nc[16], vector<unsigned char>& out) {
    out.resize(in.size());
    
    uint32_t state[16];
    uint32_t output[16];
    
    state[0] = 0x61707865;
    state[1] = 0x3320646E;
    state[2] = 0x79622D32;
    state[3] = 0x6B206574;
    
    for (int i = 0; i < 8; ++i) {
        state[4 + i] = (uint32_t)key[i * 4] | ((uint32_t)key[i * 4 + 1] << 8) | 
                       ((uint32_t)key[i * 4 + 2] << 16) | ((uint32_t)key[i * 4 + 3] << 24);
    }
    
    uint32_t counter = (uint32_t)nc[12] | ((uint32_t)nc[13] << 8) | 
                       ((uint32_t)nc[14] << 16) | ((uint32_t)nc[15] << 24);
    
    for (int i = 0; i < 3; ++i) {
        state[12 + i] = (uint32_t)nc[i * 4] | ((uint32_t)nc[i * 4 + 1] << 8) | 
                       ((uint32_t)nc[i * 4 + 2] << 16) | ((uint32_t)nc[i * 4 + 3] << 24);
    }
    
    unsigned char keystream[64];
    size_t block_idx = 0;
    
    for (size_t i = 0; i < in.size();) {
        state[15] = counter + block_idx;
        chacha20_block(state, output);
        
        for (int j = 0; j < 16 && i < in.size(); ++j) {
            keystream[j * 4] = output[j] & 0xFF;
            keystream[j * 4 + 1] = (output[j] >> 8) & 0xFF;
            keystream[j * 4 + 2] = (output[j] >> 16) & 0xFF;
            keystream[j * 4 + 3] = (output[j] >> 24) & 0xFF;
        }
        
        for (int j = 0; j < 64 && i < in.size(); ++j, ++i) {
            out[i] = in[i] ^ keystream[j];
        }
        
        block_idx++;
    }
}

void chacha20_decrypt(const vector<unsigned char>& in, const unsigned char key[32], const unsigned char nc[16], vector<unsigned char>& out) {
    chacha20_encrypt(in, key, nc, out);
}

// --- SM4-128 implementation ---

static const unsigned char SM4_SBOX[256] = {
    0xD6,0x90,0xE9,0xFE,0xCC,0xE1,0x3D,0xB7,0x16,0xB6,0x14,0xC2,0x28,0xFB,0x2C,0x05,
    0x2B,0x67,0x9A,0x76,0x2A,0xBE,0x04,0xC3,0xAA,0x44,0x13,0x26,0x49,0x86,0x06,0x99,
    0x9C,0x42,0x50,0xF4,0x91,0xEF,0x98,0x7A,0x33,0x54,0x0B,0x43,0xED,0xCF,0xAC,0x62,
    0xE4,0xB3,0x1C,0xA9,0xC9,0x08,0xE8,0x95,0x80,0xDF,0x94,0xFA,0x75,0x8F,0x3F,0xA6,
    0x47,0x07,0xA7,0xFC,0xF3,0x73,0x17,0xBA,0x83,0x59,0x3C,0x19,0xE6,0x85,0x4F,0xA8,
    0x68,0x6B,0x81,0xB2,0x71,0x64,0xDA,0x8B,0xF8,0xEB,0x0F,0x4B,0x70,0x56,0x9D,0x35,
    0x1E,0x24,0x0E,0x5E,0x63,0x58,0xD1,0xA2,0x25,0x22,0x7C,0x3B,0x01,0x21,0x78,0x87,
    0xD4,0x00,0x46,0x57,0x9F,0xD3,0x27,0x52,0x4C,0x36,0x02,0xE7,0xA0,0xC4,0xC8,0x9E,
    0xEA,0xBF,0x8A,0xD2,0x40,0xC7,0x38,0xB5,0xA3,0xF7,0xF2,0xCE,0xF9,0x61,0x15,0xA1,
    0xE0,0xAE,0x5D,0xA4,0x9B,0x34,0x1A,0x55,0xAD,0x93,0x32,0x30,0xF5,0x8C,0xB1,0xE3,
    0x1D,0xF6,0xE2,0x2E,0x82,0x66,0xCA,0x60,0xC0,0x29,0x23,0xAB,0x0D,0x53,0x4E,0x6F,
    0xD5,0xDB,0x37,0x45,0xDE,0xFD,0x8E,0x2F,0x03,0xFF,0x6A,0x72,0x6D,0x6C,0x5B,0x51,
    0x8D,0x1B,0xAF,0x92,0xBB,0xDD,0xBC,0x7F,0x11,0xD9,0x5C,0x41,0x1F,0x10,0x5A,0xD8,
    0x0A,0xC1,0x31,0x88,0xA5,0xCD,0x7B,0xBD,0x2D,0x74,0xD0,0x12,0xB8,0xE5,0xB4,0xB0,
    0x89,0x69,0x97,0x4A,0x0C,0x96,0x77,0x7E,0x65,0xB9,0xF1,0x09,0xC5,0x6E,0xC6,0x84,
    0x18,0xF0,0x7D,0xEC,0x3A,0xDC,0x4D,0x20,0x79,0xEE,0x5F,0x3E,0xD7,0xCB,0x39,0x48
};

static const uint32_t SM4_CK[32] = {
    0x00070E15,0x1C232A31,0x383F464D,0x545B6269,0x70777E85,0x8C939AA1,0xA8AFB6BD,0xC4CBD2D9,
    0xE0E7EEF5,0xFC030A11,0x181F262D,0x343B4249,0x50575E65,0x6C737A81,0x888F969D,0xA4ABB2B9,
    0xC0C7CED5,0xDCE3EAF1,0xF8FF060D,0x141B2229,0x30373E45,0x4C535A61,0x686F767D,0x848B9299,
    0xA0A7AEB5,0xBCC3CAD1,0xD8DFE6ED,0xF4FB0209,0x10171E25,0x2C333A41,0x484F565D,0x646B7279
};

uint32_t SM4_F(uint32_t x, uint32_t rk) {
    uint32_t A = x ^ rk;
    
    unsigned char a[4];
    a[0] = (A >> 24) & 0xFF;
    a[1] = (A >> 16) & 0xFF;
    a[2] = (A >> 8) & 0xFF;
    a[3] = A & 0xFF;
    
    unsigned char b[4];
    b[0] = SM4_SBOX[a[0]];
    b[1] = SM4_SBOX[a[1]];
    b[2] = SM4_SBOX[a[2]];
    b[3] = SM4_SBOX[a[3]];
    
    uint32_t B = ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | b[3];
    
    uint32_t C = B ^ rc6_rol(B, 2) ^ rc6_rol(B, 10) ^ rc6_rol(B, 18) ^ rc6_rol(B, 24);
    
    return C;
}

uint32_t SM4_T(uint32_t x) {
    unsigned char a[4];
    a[0] = (x >> 24) & 0xFF;
    a[1] = (x >> 16) & 0xFF;
    a[2] = (x >> 8) & 0xFF;
    a[3] = x & 0xFF;
    
    unsigned char b[4];
    b[0] = SM4_SBOX[a[0]];
    b[1] = SM4_SBOX[a[1]];
    b[2] = SM4_SBOX[a[2]];
    b[3] = SM4_SBOX[a[3]];
    
    uint32_t B = ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | b[3];
    
    return B ^ rc6_rol(B, 13) ^ rc6_rol(B, 23);
}

void SM4_key_expand(const unsigned char key[16], uint32_t rk[32]) {
    uint32_t MK[4];
    for (int i = 0; i < 4; ++i) {
        MK[i] = ((uint32_t)key[i * 4] << 24) | ((uint32_t)key[i * 4 + 1] << 16) | 
                ((uint32_t)key[i * 4 + 2] << 8) | key[i * 4 + 3];
    }
    
    uint32_t K[36];
    K[0] = MK[0] ^ 0xA3B1BAC6;
    K[1] = MK[1] ^ 0x56AA3350;
    K[2] = MK[2] ^ 0x677D9197;
    K[3] = MK[3] ^ 0xB27022DC;
    
    for (int i = 0; i < 32; ++i) {
        K[i + 4] = K[i] ^ SM4_T(K[i + 1] ^ K[i + 2] ^ K[i + 3] ^ SM4_CK[i]);
        rk[i] = K[i + 4];
    }
}

void SM4_ECB_encrypt(const unsigned char* in, const unsigned char* key, unsigned char* out) {
    uint32_t rk[32];
    SM4_key_expand(key, rk);
    
    uint32_t X[4];
    for (int i = 0; i < 4; ++i) {
        X[i] = ((uint32_t)in[i * 4] << 24) | ((uint32_t)in[i * 4 + 1] << 16) | 
               ((uint32_t)in[i * 4 + 2] << 8) | in[i * 4 + 3];
    }
    
    for (int i = 0; i < 32; ++i) {
        uint32_t temp = X[0] ^ SM4_F(X[1] ^ X[2] ^ X[3], rk[i]);
        X[0] = X[1];
        X[1] = X[2];
        X[2] = X[3];
        X[3] = temp;
    }
    
    for (int i = 0; i < 4; ++i) {
        out[i * 4] = (X[3 - i] >> 24) & 0xFF;
        out[i * 4 + 1] = (X[3 - i] >> 16) & 0xFF;
        out[i * 4 + 2] = (X[3 - i] >> 8) & 0xFF;
        out[i * 4 + 3] = X[3 - i] & 0xFF;
    }
}

void SM4_ECB_decrypt(const unsigned char* in, const unsigned char* key, unsigned char* out) {
    uint32_t rk[32];
    SM4_key_expand(key, rk);
    
    uint32_t X[4];
    for (int i = 0; i < 4; ++i) {
        X[i] = ((uint32_t)in[i * 4] << 24) | ((uint32_t)in[i * 4 + 1] << 16) | 
               ((uint32_t)in[i * 4 + 2] << 8) | in[i * 4 + 3];
    }
    
    for (int i = 31; i >= 0; --i) {
        uint32_t temp = X[0] ^ SM4_F(X[1] ^ X[2] ^ X[3], rk[i]);
        X[0] = X[1];
        X[1] = X[2];
        X[2] = X[3];
        X[3] = temp;
    }
    
    for (int i = 0; i < 4; ++i) {
        out[i * 4] = (X[3 - i] >> 24) & 0xFF;
        out[i * 4 + 1] = (X[3 - i] >> 16) & 0xFF;
        out[i * 4 + 2] = (X[3 - i] >> 8) & 0xFF;
        out[i * 4 + 3] = X[3 - i] & 0xFF;
    }
}

void SM4_CBC_encrypt(const vector<unsigned char>& in, const unsigned char key[16], const unsigned char iv[16], vector<unsigned char>& out) {
    out.clear();
    size_t len = in.size();
    size_t pad = 16 - (len % 16);
    vector<unsigned char> buf(in);
    buf.resize(len + pad, (unsigned char)pad);
    
    unsigned char prev[16];
    memcpy(prev, iv, 16);
    unsigned char block_in[16], block_out[16];
    
    for (size_t i = 0; i < buf.size(); i += 16) {
        for (int j = 0; j < 16; ++j) {
            block_in[j] = buf[i + j] ^ prev[j];
        }
        SM4_ECB_encrypt(block_in, key, block_out);
        out.insert(out.end(), block_out, block_out + 16);
        memcpy(prev, block_out, 16);
    }
}

void SM4_CBC_decrypt(const vector<unsigned char>& in, const unsigned char key[16], const unsigned char iv[16], vector<unsigned char>& out) {
    out.clear();
    if (in.size() % 16 != 0) return;
    
    unsigned char prev[16];
    memcpy(prev, iv, 16);
    unsigned char block_out[16], tmp_in[16];
    
    for (size_t i = 0; i < in.size(); i += 16) {
        memcpy(tmp_in, &in[i], 16);
        SM4_ECB_decrypt(tmp_in, key, block_out);
        
        unsigned char plain[16];
        for (int j = 0; j < 16; ++j) {
            plain[j] = block_out[j] ^ prev[j];
        }
        out.insert(out.end(), plain, plain + 16);
        memcpy(prev, tmp_in, 16);
    }
    
    if (!out.empty()) {
        unsigned char pad = out.back();
        if (pad >= 1 && pad <= 16) {
            bool ok = true;
            size_t n = out.size();
            for (size_t i = 0; i < pad; ++i) {
                if (out[n - 1 - i] != pad) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                out.resize(n - pad);
            }
        }
    }
}

// --- 栅栏密码(Rail Fence) implementation ---

void railfence_encrypt(const vector<unsigned char>& in, int rails, vector<unsigned char>& out) {
    if (rails < 2) {
        out = in;
        return;
    }
    
    size_t n = in.size();
    if (n == 0) {
        out = in;
        return;
    }
    
    int effective_rails = min(rails, (int)n);
    vector<vector<unsigned char>> rail(effective_rails);
    int curr_rail = 0;
    bool down = true;
    
    for (unsigned char c : in) {
        rail[curr_rail].push_back(c);
        if (curr_rail == 0) down = true;
        else if (curr_rail == effective_rails - 1) down = false;
        curr_rail += down ? 1 : -1;
    }
    
    out.clear();
    for (auto& r : rail) {
        out.insert(out.end(), r.begin(), r.end());
    }
}

void railfence_decrypt(const vector<unsigned char>& in, int rails, vector<unsigned char>& out) {
    if (rails < 2) {
        out = in;
        return;
    }
    
    size_t n = in.size();
    if (n == 0) {
        out = in;
        return;
    }
    
    int effective_rails = min(rails, (int)n);
    vector<int> len(effective_rails, 0);
    
    int curr_rail = 0;
    bool down = true;
    for (size_t i = 0; i < n; ++i) {
        len[curr_rail]++;
        if (curr_rail == 0) down = true;
        else if (curr_rail == effective_rails - 1) down = false;
        curr_rail += down ? 1 : -1;
    }
    
    vector<size_t> start(effective_rails);
    start[0] = 0;
    for (int i = 1; i < effective_rails; ++i) {
        start[i] = start[i - 1] + len[i - 1];
    }
    
    out.clear();
    out.reserve(n);
    vector<int> ptr(effective_rails, 0);
    curr_rail = 0;
    down = true;
    for (size_t i = 0; i < n; ++i) {
        out.push_back(in[start[curr_rail] + ptr[curr_rail]]);
        ptr[curr_rail]++;
        if (curr_rail == 0) down = true;
        else if (curr_rail == effective_rails - 1) down = false;
        curr_rail += down ? 1 : -1;
    }
}

// --- 列置换密码(Columnar Transposition) implementation ---

void columnar_encrypt(const vector<unsigned char>& in, const unsigned char key[8], vector<unsigned char>& out) {
    out.clear();
    size_t n = in.size();
    size_t pad = 64 - (n % 64);
    vector<unsigned char> buf(in);
    buf.resize(n + pad, (unsigned char)pad);
    
    for (size_t offset = 0; offset < buf.size(); offset += 64) {
        unsigned char grid[8][8];
        for (int i = 0; i < 8; ++i) {
            for (int j = 0; j < 8; ++j) {
                grid[i][j] = buf[offset + i * 8 + j];
            }
        }
        
        for (int k = 0; k < 8; ++k) {
            int col = key[k] % 8;
            for (int i = 0; i < 8; ++i) {
                out.push_back(grid[i][col]);
            }
        }
    }
}

void columnar_decrypt(const vector<unsigned char>& in, const unsigned char key[8], vector<unsigned char>& out) {
    out.clear();
    size_t n = in.size();
    if (n % 64 != 0) return;
    
    for (size_t offset = 0; offset < n; offset += 64) {
        unsigned char grid[8][8] = {0};
        int idx = 0;
        
        for (int k = 0; k < 8; ++k) {
            int col = key[k] % 8;
            for (int i = 0; i < 8; ++i) {
                grid[i][col] = in[offset + idx++];
            }
        }
        
        for (int i = 0; i < 8; ++i) {
            for (int j = 0; j < 8; ++j) {
                out.push_back(grid[i][j]);
            }
        }
    }
    
    if (!out.empty()) {
        unsigned char pad = out.back();
        if (pad > 0 && pad <= 64) {
            bool valid = true;
            for (size_t i = out.size() - pad; i < out.size(); ++i) {
                if (out[i] != pad) {
                    valid = false;
                    break;
                }
            }
            if (valid) {
                out.resize(out.size() - pad);
            }
        }
    }
}

// --- Enigma 机 implementation ---

void enigma_encrypt(const vector<unsigned char>& in, const unsigned char key[32], vector<unsigned char>& out) {
    out.resize(in.size());
    
    int rotor_positions[16];
    for (int i = 0; i < 16; ++i) {
        rotor_positions[i] = key[i];
    }
    
    unsigned char plugboard[256];
    for (int i = 0; i < 256; ++i) plugboard[i] = i;
    
    {
        unsigned char pb[256];
        for (int i = 0; i < 256; ++i) pb[i] = i;
        uint32_t seed = ((uint32_t)key[16] << 24) | ((uint32_t)key[17] << 16) | 
                        ((uint32_t)key[18] << 8) | (uint32_t)key[19];
        for (int i = 255; i > 0; --i) {
            seed = seed * 1103515245 + 12345;
            int j = (seed >> 16) % (i + 1);
            unsigned char tmp = pb[i];
            pb[i] = pb[j];
            pb[j] = tmp;
        }
        for (int i = 0; i < 8; ++i) {
            swap(plugboard[pb[i * 2]], plugboard[pb[i * 2 + 1]]);
        }
    }
    
    unsigned char reflector[256];
    for (int i = 0; i < 256; ++i) reflector[i] = i;
    for (int i = 0; i < 128; ++i) {
        swap(reflector[i], reflector[255 - i]);
    }
    
    unsigned char rotors[16][256];
    for (int r = 0; r < 16; ++r) {
        for (int i = 0; i < 256; ++i) rotors[r][i] = i;
        unsigned int seed = r * 17 + 1;
        for (int i = 255; i > 0; --i) {
            seed = seed * 1103515245 + 12345;
            int j = (seed >> 16) % (i + 1);
            swap(rotors[r][i], rotors[r][j]);
        }
    }
    
    unsigned char rotor_inverses[16][256];
    for (int r = 0; r < 16; ++r) {
        for (int i = 0; i < 256; ++i) {
            rotor_inverses[r][rotors[r][i]] = i;
        }
    }
    
    for (size_t idx = 0; idx < in.size(); ++idx) {
        unsigned char c = in[idx];
        
        c = plugboard[c];
        
        for (int r = 0; r < 16; ++r) {
            int pos = (c + rotor_positions[r]) % 256;
            c = rotors[r][pos];
        }
        
        c = reflector[c];
        
        for (int r = 15; r >= 0; --r) {
            int inv_pos = (rotor_inverses[r][c] - rotor_positions[r] + 256) % 256;
            c = inv_pos;
        }
        
        c = plugboard[c];
        
        out[idx] = c;
        
        rotor_positions[0] = (rotor_positions[0] + 1) % 256;
        for (int r = 0; r < 15 && rotor_positions[r] == 0; ++r) {
            rotor_positions[r + 1] = (rotor_positions[r + 1] + 1) % 256;
        }
    }
}

void enigma_decrypt(const vector<unsigned char>& in, const unsigned char key[32], vector<unsigned char>& out) {
    enigma_encrypt(in, key, out);
}

// --- 密钥派生模块 ---

void derive_key_aes128(const unsigned char* raw_key, const unsigned char md5[16], unsigned char derived_key[32]) {
    for (int i = 0; i < 32; ++i) {
        derived_key[i] = raw_key[i % 16];
    }
    xor_with_md5(derived_key, 32, md5);
    position_swap(derived_key);
}

void derive_key_3des168(const unsigned char* raw_key, const unsigned char md5[16], unsigned char derived_key[32]) {
    for (int i = 0; i < 42; ++i) {
        if (i < 32) {
            derived_key[i] = raw_key[i % 21];
        }
    }
    xor_with_md5(derived_key, 32, md5);
    position_swap(derived_key);
}

void derive_key_rc6_256(const unsigned char* raw_key, const unsigned char md5[16], unsigned char derived_key[32]) {
    memcpy(derived_key, raw_key, 32);
    xor_with_md5(derived_key, 32, md5);
    position_swap(derived_key);
}

void derive_key_chacha20(const unsigned char* raw_key, const unsigned char md5[16], unsigned char derived_key[32]) {
    memcpy(derived_key, raw_key, 32);
    xor_with_md5(derived_key, 32, md5);
    position_swap(derived_key);
}

void derive_key_sm4_128(const unsigned char* raw_key, const unsigned char md5[16], unsigned char derived_key[32]) {
    for (int i = 0; i < 32; ++i) {
        derived_key[i] = raw_key[i % 16];
    }
    xor_with_md5(derived_key, 32, md5);
    position_swap(derived_key);
}

void derive_key_railfence(uint16_t raw_key, unsigned char derived_key[32]) {
    make_password_source(derived_key);
    for (int i = 0; i < 16; ++i) {
        int byte_idx = i;
        int bit_pos = i % 8;
        unsigned char mask = 1 << bit_pos;
        if (raw_key & (1 << i)) {
            derived_key[byte_idx] ^= mask;
        }
    }
    position_swap(derived_key);
}

void derive_key_columnar(const unsigned char* raw_key, unsigned char derived_key[32]) {
    make_password_source(derived_key);
    unsigned char expanded[32];
    for (int i = 0; i < 8; i += 2) {
        uint32_t pair = ((uint32_t)raw_key[i] << 24) | ((uint32_t)raw_key[i + 1] << 16) |
                        ((uint32_t)raw_key[i] << 8) | raw_key[i + 1];
        for (int j = 0; j < 4; ++j) {
            expanded[i * 4 + j] = (pair >> (24 - j * 8)) & 0xFF;
        }
    }
    bit_xor_with_source(expanded, 32, derived_key);
    memcpy(derived_key, expanded, 32);
    position_swap(derived_key);
}

void derive_key_enigma(const unsigned char* raw_key, const unsigned char md5[16], unsigned char derived_key[32]) {
    memcpy(derived_key, raw_key, 32);
    xor_with_md5(derived_key, 32, md5);
    position_swap(derived_key);
}

void reverse_derive_aes128(unsigned char* derived_key, const unsigned char md5[16], unsigned char raw_key[16]) {
    position_swap(derived_key);
    xor_with_md5(derived_key, 32, md5);
    for (int i = 0; i < 16; ++i) {
        raw_key[i] = derived_key[i];
    }
}

void reverse_derive_3des168(unsigned char* derived_key, const unsigned char md5[16], unsigned char raw_key[24]) {
    position_swap(derived_key);
    xor_with_md5(derived_key, 32, md5);
    for (int i = 0; i < 24; ++i) {
        raw_key[i] = derived_key[i];
    }
}

void reverse_derive_rc6_256(unsigned char* derived_key, const unsigned char md5[16], unsigned char raw_key[32]) {
    position_swap(derived_key);
    xor_with_md5(derived_key, 32, md5);
    memcpy(raw_key, derived_key, 32);
}

void reverse_derive_chacha20(unsigned char* derived_key, const unsigned char md5[16], unsigned char raw_key[32]) {
    position_swap(derived_key);
    xor_with_md5(derived_key, 32, md5);
    memcpy(raw_key, derived_key, 32);
}

void reverse_derive_sm4_128(unsigned char* derived_key, const unsigned char md5[16], unsigned char raw_key[16]) {
    position_swap(derived_key);
    xor_with_md5(derived_key, 32, md5);
    for (int i = 0; i < 16; ++i) {
        raw_key[i] = derived_key[i];
    }
}

uint16_t reverse_derive_railfence(unsigned char* derived_key) {
    position_swap(derived_key);
    unsigned char source[32];
    make_password_source(source);
    for (int i = 0; i < 16; ++i) {
        int byte_idx = i;
        int bit_pos = i % 8;
        unsigned char mask = 1 << bit_pos;
        derived_key[byte_idx] ^= (source[byte_idx] & mask) ? mask : 0;
    }
    uint16_t raw_key = 0;
    for (int i = 0; i < 16; ++i) {
        int byte_idx = i;
        int bit_pos = i % 8;
        if (derived_key[byte_idx] & (1 << bit_pos)) {
            raw_key |= (1 << i);
        }
    }
    return raw_key;
}

void reverse_derive_columnar(unsigned char* derived_key, unsigned char raw_key[8]) {
    position_swap(derived_key);
    unsigned char source[32];
    make_password_source(source);
    bit_xor_with_source(derived_key, 32, source);
    
    for (int i = 0; i < 8; ++i) {
        raw_key[i] = derived_key[i] % 8;
    }
}

void reverse_derive_enigma(unsigned char* derived_key, const unsigned char md5[16], unsigned char raw_key[32]) {
    position_swap(derived_key);
    xor_with_md5(derived_key, 32, md5);
    memcpy(raw_key, derived_key, 32);
}

// Read file into vector
bool read_file(const fs::path &p, vector<unsigned char>& out){
    ifstream ifs(p, ios::binary);
    if(!ifs) return false;
    ifs.seekg(0, ios::end);
    size_t sz = (size_t)ifs.tellg();
    ifs.seekg(0, ios::beg);
    out.resize(sz);
    if(sz) ifs.read((char*)out.data(), sz);
    return true;
}

bool write_file(const fs::path &p, const vector<unsigned char>& data){
    fs::create_directories(p.parent_path());
    ofstream ofs(p, ios::binary);
    if(!ofs) return false;
    if(!data.empty()) ofs.write((const char*)data.data(), data.size());
    return true;
}

// Apply process to single file: encrypt (no-key mode) or decrypt (no-key)

int process_encrypt_file(const fs::path &inpath, const fs::path &outdir, int mask_type){
    vector<unsigned char> data;
    if(!read_file(inpath, data)){ cerr<<"Failed read "<<inpath<<"\n"; return 1; }
    uint32_t crc_before = crc32(data);
    unsigned char md5sum[16]; md5(data, md5sum);
    unsigned char sha256sum[32]; sha256(data, sha256sum);
    cout<<"[Encrypt] file: "<<inpath.filename()<<"\n";
    cout<<"  CRC32(before)=0x"<<hex<<setw(8)<<setfill('0')<<crc_before<<dec<<setfill(' ')<<"\n";
    cout<<"  MD5(before)="; print_hex(md5sum,16);
    cout<<"  SHA256(before)="; print_hex(sha256sum,32);

    vector<unsigned char> working = data;
    auto t_mask_start = std::chrono::high_resolution_clock::now();
    apply_mask(working, mask_type, crc_before, md5sum, sha256sum);
    auto t_mask_end = std::chrono::high_resolution_clock::now();
    double mask_time_ms = std::chrono::duration<double, std::milli>(t_mask_end - t_mask_start).count();

    FMHeader hdr;
    hdr.magic[0]='F'; hdr.magic[1]='M';
    auto ftime = fs::last_write_time(inpath);
    auto sctp = std::chrono::system_clock::now() + (ftime - fs::file_time_type::clock::now());
    std::time_t tt = std::chrono::system_clock::to_time_t(sctp);
    hdr.timestamp = (uint32_t)tt;
    hdr.mask_type = (uint8_t)mask_type;
    hdr.crc_before = crc_before;
    memcpy(hdr.md5, md5sum, 16);
    memcpy(hdr.sha256, sha256sum, 32);

    vector<unsigned char> payload;
    unsigned char derived_key[32];
    double encrypt_time_ms = 0.0;

    if(g_key_type >= 0 && g_key_type <= 8){
        auto t_enc_start = std::chrono::high_resolution_clock::now();
        unsigned char raw_key[32];
        for(int i=0; i<32; i++) raw_key[i] = (unsigned char)(g_rng() % 256);

        switch(g_key_type){
            case 0: { // AES-128-CBC (key_type=0x10)
                hdr.key_type = 0x10;
                unsigned char tmp[32];
                for(int i=0; i<32; i++) tmp[i] = raw_key[i % 16];
                xor_with_md5(tmp, 32, md5sum);
                position_swap(tmp);
                memcpy(derived_key, tmp, 32);
                unsigned char iv[16];
                fill_from_timestamp(iv, 16, hdr.timestamp);
                AES128_CBC_encrypt(working, raw_key, iv, payload);
                break;
            }
            case 1: { // 3DES-168 (key_type=0x08)
                hdr.key_type = 0x08;
                unsigned char tmp[32];
                for(int i=0; i<32; i++) tmp[i] = raw_key[i % 21];
                xor_with_md5(tmp, 32, md5sum);
                position_swap(tmp);
                memcpy(derived_key, tmp, 32);
                unsigned char iv[8];
                fill_from_timestamp(iv, 8, hdr.timestamp);
                unsigned char des3_key[24];
                memcpy(des3_key, raw_key, 24);
                DES3_CBC_encrypt(working, des3_key, iv, payload);
                break;
            }
            case 2: { // RC6-256 (key_type=0x04)
                hdr.key_type = 0x04;
                unsigned char tmp[32];
                memcpy(tmp, raw_key, 32);
                xor_with_md5(tmp, 32, md5sum);
                position_swap(tmp);
                memcpy(derived_key, tmp, 32);
                RC6_ECB_encrypt_buffer(working, raw_key, payload);
                break;
            }
            case 3: { // ChaCha20 (key_type=0x02)
                hdr.key_type = 0x02;
                unsigned char tmp[32];
                memcpy(tmp, raw_key, 32);
                xor_with_md5(tmp, 32, md5sum);
                position_swap(tmp);
                memcpy(derived_key, tmp, 32);
                unsigned char nc[16];
                fill_from_timestamp(nc, 16, hdr.timestamp);
                chacha20_encrypt(working, raw_key, nc, payload);
                break;
            }
            case 4: { // SM4-128-CBC (key_type=0x01)
                hdr.key_type = 0x01;
                unsigned char tmp[32];
                for(int i=0; i<32; i++) tmp[i] = raw_key[i % 16];
                xor_with_md5(tmp, 32, md5sum);
                position_swap(tmp);
                memcpy(derived_key, tmp, 32);
                unsigned char iv[16];
                fill_from_timestamp(iv, 16, hdr.timestamp);
                SM4_CBC_encrypt(working, raw_key, iv, payload);
                break;
            }
            case 5: { // Rail Fence (key_type=0x80)
                hdr.key_type = 0x80;
                uint16_t rail_key = (uint16_t)(((uint16_t)raw_key[0] << 8) | raw_key[1]);
                if(rail_key < 2) rail_key = 2;
                make_password_source(derived_key);
                for(int i=0; i<16; i++){
                    int byte_idx = i;
                    int bit_pos = i % 8;
                    unsigned char mask = 1 << bit_pos;
                    if(rail_key & (1 << i)){
                        derived_key[byte_idx] ^= mask;
                    }
                }
                position_swap(derived_key);
                railfence_encrypt(working, rail_key, payload);
                break;
            }
            case 6: { // Columnar Transposition (key_type=0x40)
                hdr.key_type = 0x40;
                unsigned char col_key[8];
                for(int i=0; i<8; i++) col_key[i] = i;
                for(int i=7; i>0; i--){
                    int j = g_rng() % (i+1);
                    swap(col_key[i], col_key[j]);
                }
                unsigned char pairing[32];
                for(int i=0; i<4; i++){
                    uint16_t pair = ((uint16_t)col_key[2*i] << 8) | col_key[2*i+1];
                    for(int j=0; j<4; j++){
                        pairing[i*8 + j*2] = (pair >> 8) & 0xFF;
                        pairing[i*8 + j*2 + 1] = pair & 0xFF;
                    }
                }
                make_password_source(derived_key);
                bit_xor_with_source(pairing, 32, PASSWORD_SOURCE);
                memcpy(derived_key, pairing, 32);
                position_swap(derived_key);
                columnar_encrypt(working, col_key, payload);
                break;
            }
            case 7: { // Enigma (key_type=0x20)
                hdr.key_type = 0x20;
                memcpy(derived_key, raw_key, 32);
                xor_with_md5(derived_key, 32, md5sum);
                position_swap(derived_key);
                enigma_encrypt(working, raw_key, payload);
                break;
            }
            default:
                hdr.key_type = 0x00;
                payload = working;
        }

        auto t_enc_end = std::chrono::high_resolution_clock::now();
        encrypt_time_ms = std::chrono::duration<double, std::milli>(t_enc_end - t_enc_start).count();
        cout<<"  Key: k-";
        string key_str = "k-";
        char hexbuf[3];
        for(int i=0; i<32; i++){
            sprintf(hexbuf, "%02X", derived_key[i]);
            key_str += hexbuf;
            printf("%02X", derived_key[i]);
        }
        cout<<"\n";
        if(g_recovery_mode){
            ofstream fout("recovery.txt", ios::app);
            if(fout.is_open()){
                fout<<key_str<<"\n";
                fout.close();
                cout<<"  密钥已保存到 recovery.txt\n";
            }
        }
    } else {
        hdr.key_type = 0x00;
        payload = working;
    }
    uint32_t crc_after = crc32(payload);
    hdr.crc_after = crc_after;

    cout<<"  CRC32(after)=0x"<<hex<<setw(8)<<setfill('0')<<crc_after<<dec<<setfill(' ')<<"\n";
    cout<<"  掩码处理耗时: "<<fixed<<setprecision(3)<<mask_time_ms<<" ms\n";
    cout<<"  加密处理耗时: "<<fixed<<setprecision(3)<<encrypt_time_ms<<" ms\n";

    vector<unsigned char> out;
    out.resize(sizeof(FMHeader));
    memcpy(out.data(), &hdr, sizeof(FMHeader));
    out.insert(out.end(), payload.begin(), payload.end());
    fs::path outpath = outdir / inpath.filename();
    if(!write_file(outpath, out)){ cerr<<"Failed write "<<outpath<<"\n"; return 1; }
    cout<<"Wrote: "<<outpath<<"\n";
    return 0;
}

int process_decrypt_file(const fs::path &inpath, const fs::path &outdir){
    vector<unsigned char> raw;
    if(!read_file(inpath, raw)){ cerr<<"Failed read "<<inpath<<"\n"; return 1; }
    if(raw.size() < sizeof(FMHeader)){ cerr<<"Not a valid file (too small)"<<"\n"; return 1; }
    FMHeader hdr;
    memcpy(&hdr, raw.data(), sizeof(FMHeader));
    if(hdr.magic[0]!='F' || hdr.magic[1]!='M'){ cerr<<"Invalid magic"<<"\n"; return 1; }
    vector<unsigned char> body(raw.begin()+sizeof(FMHeader), raw.end());
    uint32_t crc_after_calc = crc32(body);
    cout<<"[Decrypt] file: "<<inpath.filename()<<"\n";
    cout<<"  CRC32(in file header)=0x"<<hex<<setw(8)<<setfill('0')<<hdr.crc_after<<dec<<setfill(' ')<<"\n";
    cout<<"  CRC32(calculated on encrypted body)=0x"<<hex<<setw(8)<<setfill('0')<<crc_after_calc<<dec<<setfill(' ')<<"\n";
    if(crc_after_calc != hdr.crc_after){ cerr<<"CRC after mismatch (encrypted body)\n"; return 1; }

    vector<unsigned char> masked_data;
    double decrypt_time_ms = 0.0;
    if(hdr.key_type != 0x00){
        auto t_dec_start = std::chrono::high_resolution_clock::now();
        if(!g_has_key){
            cerr<<"File encrypted but no key provided\n"; return 1;
        }

        unsigned char derived_key[32];
        if(g_key.size() >= 32){
            memcpy(derived_key, g_key.data(), 32);
        } else {
            memset(derived_key, 0, 32);
            memcpy(derived_key, g_key.data(), g_key.size());
        }

        unsigned char md5sum[16];
        memcpy(md5sum, hdr.md5, 16);

        vector<unsigned char> plain;

        switch(hdr.key_type){
            case 0x10: { // AES-128-CBC
                position_swap(derived_key);
                xor_with_md5(derived_key, 32, md5sum);
                unsigned char aes_key[16];
                memcpy(aes_key, derived_key, 16);
                unsigned char iv[16];
                fill_from_timestamp(iv, 16, hdr.timestamp);
                AES128_CBC_decrypt(body, aes_key, iv, plain);
                break;
            }
            case 0x08: { // 3DES-168
                position_swap(derived_key);
                xor_with_md5(derived_key, 32, md5sum);
                unsigned char des3_key[24];
                memcpy(des3_key, derived_key, 24);
                unsigned char iv[8];
                fill_from_timestamp(iv, 8, hdr.timestamp);
                DES3_CBC_decrypt(body, des3_key, iv, plain);
                break;
            }
            case 0x04: { // RC6-256
                position_swap(derived_key);
                xor_with_md5(derived_key, 32, md5sum);
                RC6_ECB_decrypt_buffer(body, derived_key, plain);
                break;
            }
            case 0x02: { // ChaCha20
                position_swap(derived_key);
                xor_with_md5(derived_key, 32, md5sum);
                unsigned char nc[16];
                fill_from_timestamp(nc, 16, hdr.timestamp);
                chacha20_decrypt(body, derived_key, nc, plain);
                break;
            }
            case 0x01: { // SM4-128-CBC
                position_swap(derived_key);
                xor_with_md5(derived_key, 32, md5sum);
                unsigned char sm4_key[16];
                memcpy(sm4_key, derived_key, 16);
                unsigned char iv[16];
                fill_from_timestamp(iv, 16, hdr.timestamp);
                SM4_CBC_decrypt(body, sm4_key, iv, plain);
                break;
            }
            case 0x80: { // Rail Fence
                position_swap(derived_key);
                unsigned char source[32];
                make_password_source(source);
                uint16_t rail_key = 0;
                for(int i=0; i<16; i++){
                    int byte_idx = i;
                    int bit_pos = i % 8;
                    unsigned char mask = 1 << bit_pos;
                    int src_bit = (source[byte_idx] & mask) ? 1 : 0;
                    int key_bit = (derived_key[byte_idx] & mask) ? 1 : 0;
                    if(src_bit ^ key_bit){
                        rail_key |= (1 << i);
                    }
                }
                if(rail_key < 2) rail_key = 2;
                railfence_decrypt(body, rail_key, plain);
                break;
            }
            case 0x40: { // Columnar Transposition
                position_swap(derived_key);
                bit_xor_with_source(derived_key, 32, PASSWORD_SOURCE);
                unsigned char col_key[8];
                for(int i=0; i<4; i++){
                    uint16_t pair = ((uint16_t)derived_key[i*8] << 8) | derived_key[i*8 + 1];
                    col_key[2*i] = (pair >> 8) & 0xFF;
                    col_key[2*i+1] = pair & 0xFF;
                }
                columnar_decrypt(body, col_key, plain);
                break;
            }
            case 0x20: { // Enigma
                position_swap(derived_key);
                xor_with_md5(derived_key, 32, md5sum);
                enigma_decrypt(body, derived_key, plain);
                break;
            }
            default:
                cerr<<"Unknown key type: 0x"<<hex<<(int)hdr.key_type<<dec<<"\n";
                return 1;
        }
        masked_data = std::move(plain);
        auto t_dec_end = std::chrono::high_resolution_clock::now();
        decrypt_time_ms = std::chrono::duration<double, std::milli>(t_dec_end - t_dec_start).count();
    } else {
        masked_data = body;
    }

    auto t_mask_start = std::chrono::high_resolution_clock::now();
    reverse_mask(masked_data, hdr.mask_type, hdr.crc_before, hdr.md5, hdr.sha256);
    auto t_mask_end = std::chrono::high_resolution_clock::now();
    double mask_time_ms = std::chrono::duration<double, std::milli>(t_mask_end - t_mask_start).count();
    unsigned char md5sum[16]; md5(masked_data, md5sum);
    unsigned char sha256sum[32]; sha256(masked_data, sha256sum);
    uint32_t crc_before_calc = crc32(masked_data);
    cout<<"  CRC32(after decryption)=0x"<<hex<<setw(8)<<setfill('0')<<crc_before_calc<<dec<<setfill(' ')<<"\n";
    cout<<"  MD5(after)="; print_hex(md5sum,16);
    cout<<"  SHA256(after)="; print_hex(sha256sum,32);
    cout<<"  解密处理耗时: "<<fixed<<setprecision(3)<<decrypt_time_ms<<" ms\n";
    cout<<"  掩码还原耗时: "<<fixed<<setprecision(3)<<mask_time_ms<<" ms\n";
    if(memcmp(md5sum, hdr.md5, 16)!=0){ cerr<<"MD5 mismatch after decrypt\n"; return 1; }
    if(memcmp(sha256sum, hdr.sha256, 32)!=0){ cerr<<"SHA256 mismatch after decrypt\n"; return 1; }
    if(crc_before_calc != hdr.crc_before){ cerr<<"CRC before mismatch after decrypt\n"; return 1; }
    fs::path outpath = outdir / inpath.filename();
    if(!write_file(outpath, masked_data)){ cerr<<"Failed write "<<outpath<<"\n"; return 1; }
    std::time_t t = hdr.timestamp;
    auto sctp2 = std::chrono::system_clock::from_time_t(t);
    auto ftime2 = fs::file_time_type::clock::now() + (sctp2 - std::chrono::system_clock::now());
    fs::last_write_time(outpath, ftime2);
    cout<<"Decrypted: "<<outpath<<"\n";
    return 0;
}

void usage(){
    cout<<"============================================================\n";
    cout<<"  FileMask - 文件保护工具 (v4)\n";
    cout<<"  58种掩码变换 + 8种加密算法\n";
    cout<<"============================================================\n";
    cout<<"\n用法:\n";
    cout<<"  加密: filemask.exe -i <输入路径> -a <算法> -m <掩码> [选项]\n";
    cout<<"  解密: filemask.exe -d -i <输入路径> -k <密钥> [选项]\n";
    cout<<"\n选项说明:\n";
    cout<<"  -i <路径>     输入文件或目录(必填,目录递归遍历)\n";
    cout<<"  -a <算法>     加密算法,取值 0-7,8=无加密 (默认: 8 无加密)\n";
    cout<<"  -m <类型>     掩码类型,取值 0-57 (默认: 1 全字节XOR 0xFF)\n";
    cout<<"  -d            启用解密模式 (默认: 加密模式)\n";
    cout<<"  -k <密钥>     解密密钥 (k-开头的64字符十六进制,解密必填)\n";
    cout<<"  -o <目录>     输出目录 (默认: .\\opt)\n";
    cout<<"  -t <数量>     线程数 (默认: 1)\n";
    cout<<"  -r            密钥恢复模式: 加密时保存密钥到 recovery.txt\n";
    cout<<"                            解密时从 recovery.txt 逐个尝试密钥\n";
    cout<<"  -h            显示此帮助信息\n";
    cout<<"\n算法列表 (-a 参数):\n";
    cout<<"  0 - AES-128-CBC       1 - 3DES-168\n";
    cout<<"  2 - RC6-256           3 - ChaCha20\n";
    cout<<"  4 - SM4-128-CBC       5 - 栅栏密码 (Rail Fence)\n";
    cout<<"  6 - 列置换密码 (Columnar)  7 - Enigma Machine\n";
    cout<<"\n掩码类型 (-m 参数): 0-57\n";
    cout<<"  [恒等]\n";
    cout<<"    0  - 无操作(恒等变换)\n";
    cout<<"  [XOR变换 - 全字节]\n";
    cout<<"    1  - b ^= 0xFF (全字节取反XOR)\n";
    cout<<"    4  - b ^= 0xF0 (高4位取反XOR)\n";
    cout<<"    7  - b ^= 0x0F (低4位取反XOR)\n";
    cout<<"    10 - b ^= 0xAA (10101010模式XOR)\n";
    cout<<"    13 - b ^= 0x55 (01010101模式XOR)\n";
    cout<<"  [XOR变换 - 偶数位]\n";
    cout<<"    2  - 偶数位 b ^= 0xFF\n";
    cout<<"    5  - 偶数位 b ^= 0xF0\n";
    cout<<"    8  - 偶数位 b ^= 0x0F\n";
    cout<<"    11 - 偶数位 b ^= 0xAA\n";
    cout<<"    14 - 偶数位 b ^= 0x55\n";
    cout<<"  [XOR变换 - 奇数位]\n";
    cout<<"    3  - 奇数位 b ^= 0xFF\n";
    cout<<"    6  - 奇数位 b ^= 0xF0\n";
    cout<<"    9  - 奇数位 b ^= 0x0F\n";
    cout<<"    12 - 奇数位 b ^= 0xAA\n";
    cout<<"    15 - 奇数位 b ^= 0x55\n";
    cout<<"  [XOR变换 - 素数位]\n";
    cout<<"    16 - 素数位 b ^= 0xFF\n";
    cout<<"    17 - 素数位 b ^= 0xF0\n";
    cout<<"    18 - 素数位 b ^= 0x0F\n";
    cout<<"    19 - 素数位 b ^= 0xAA\n";
    cout<<"    20 - 素数位 b ^= 0x55\n";
    cout<<"  [XOR变换 - 斐波那契位]\n";
    cout<<"    21 - 斐波那契位 b ^= 0xFF\n";
    cout<<"    22 - 斐波那契位 b ^= 0xF0\n";
    cout<<"    23 - 斐波那契位 b ^= 0x0F\n";
    cout<<"    24 - 斐波那契位 b ^= 0xAA\n";
    cout<<"    25 - 斐波那契位 b ^= 0x55\n";
    cout<<"  [XOR变换 - 完全平方位]\n";
    cout<<"    26 - 完全平方位 b ^= 0xFF\n";
    cout<<"    27 - 完全平方位 b ^= 0xF0\n";
    cout<<"    28 - 完全平方位 b ^= 0x0F\n";
    cout<<"    29 - 完全平方位 b ^= 0xAA\n";
    cout<<"    30 - 完全平方位 b ^= 0x55\n";
    cout<<"  [按位取反]\n";
    cout<<"    31 - 全字节按位取反 b = ~b\n";
    cout<<"    32 - 偶数位按位取反\n";
    cout<<"    33 - 奇数位按位取反\n";
    cout<<"    34 - 素数位按位取反\n";
    cout<<"    35 - 斐波那契位按位取反\n";
    cout<<"    36 - 完全平方位按位取反\n";
    cout<<"  [字节循环左移]\n";
    cout<<"    37 - ROL(b, 1) 循环左移1位\n";
    cout<<"    38 - ROL(b, 2) 循环左移2位\n";
    cout<<"    39 - ROL(b, 3) 循环左移3位\n";
    cout<<"    40 - ROL(b, 4) 循环左移4位(自逆)\n";
    cout<<"    41 - ROL(b, 5) 循环左移5位\n";
    cout<<"    42 - ROL(b, 6) 循环左移6位\n";
    cout<<"    43 - ROL(b, 7) 循环左移7位\n";
    cout<<"  [XOR模板]\n";
    cout<<"    44 - b ^= 0x55 (同掩码13)\n";
    cout<<"    45 - b ^= 0xAA (同掩码10)\n";
    cout<<"  [位反转与置换]\n";
    cout<<"    46 - reverse_bits(b) 字节内位反转\n";
    cout<<"    47 - 按位置换 {0,6,2,4,3,5,1,7}\n";
    cout<<"    48 - 按位置换 {7,1,5,3,4,2,6,0}\n";
    cout<<"  [校验流XOR]\n";
    cout<<"    49 - b ^= crc32_byte[i % 4]\n";
    cout<<"    50 - b ^= md5[i % 16]\n";
    cout<<"    51 - b ^= sha256[i % 32]\n";
    cout<<"  [格雷码]\n";
    cout<<"    52 - 全字节格雷码编码\n";
    cout<<"    53 - 偶数位格雷码编码\n";
    cout<<"    54 - 奇数位格雷码编码\n";
    cout<<"  [跨字节操作]\n";
    cout<<"    55 - 首尾字节交换 swap(data[0], data[n-1])\n";
    cout<<"    56 - 相邻2字节交换\n";
    cout<<"    57 - 4字节组内反序\n";
    cout<<"\n说明:\n";
    cout<<"  - 加密模式: 程序内部自动生成密钥,输出 k-<64字符十六进制>\n";
    cout<<"  - 解密模式: 必须提供 -k 参数,密钥格式为 k-<64字符十六进制>\n";
    cout<<"  - 支持单个文件或整个目录的批量处理\n";
    cout<<"  - 输出文件保留原文件修改时间\n";
    cout<<"\n性能参考 (50MB数据,仅供参考):\n";
    cout<<"  掩码速度分级:\n";
    cout<<"    [极快]  55              ~23ms   (首尾交换)\n";
    cout<<"    [很快]  0,2,3,5,6,8,9,  ~33ms   (恒等/奇偶位XOR/按位取反/格雷码等)\n";
    cout<<"            11,12,14,15,31,\n";
    cout<<"            32,33,53,54,56\n";
    cout<<"    [快]    1,4,7,10,13,    ~45ms   (全字节XOR/旋转/校验流XOR等)\n";
    cout<<"            37-45,49,50,52,57\n";
    cout<<"    [中]    40,51           ~55ms   (循环左移4位/sha256流XOR)\n";
    cout<<"    [较快]  26-30,36        ~100ms  (完全平方位)\n";
    cout<<"    [较慢]  46-48           ~320ms  (位反转/按位置换)\n";
    cout<<"    [慢]    21-25,35        ~420ms  (斐波那契位)\n";
    cout<<"    [很慢]  16-20,34        ~13s    (素数位)\n";
    cout<<"  算法速度分级:\n";
    cout<<"    [极快]  6 列置换密码     ~73ms\n";
    cout<<"    [极快]  3 ChaCha20      ~82ms\n";
    cout<<"    [快]    5 栅栏密码       ~177ms\n";
    cout<<"    [中]    4 SM4-128-CBC   ~860ms\n";
    cout<<"    [中]    0 AES-128-CBC   ~1.1s\n";
    cout<<"    [中]    2 RC6-256       ~1.3s\n";
    cout<<"    [慢]    7 Enigma        ~3.6s\n";
    cout<<"    [很慢]  1 3DES-168      ~28s\n";
    cout<<"\n示例:\n";
    cout<<"  # 使用默认设置加密 (掩码1 + 无加密)\n";
    cout<<"  filemask -i secret.txt\n";
    cout<<"\n";
    cout<<"  # 使用 AES-128 + 掩码12 加密单个文件\n";
    cout<<"  filemask -i secret.txt -a 0 -m 12\n";
    cout<<"\n";
    cout<<"  # 加密并保存密钥到 recovery.txt\n";
    cout<<"  filemask -i secret.txt -a 0 -m 12 -r\n";
    cout<<"\n";
    cout<<"  # 解密文件 (密钥从加密输出中复制)\n";
    cout<<"  filemask -d -i secret.txt.fm -k k-1a2b3c4d5e6f708192a3b4c5d6e7f809...\n";
    cout<<"\n";
    cout<<"  # 使用 recovery.txt 中的密钥自动尝试解密\n";
    cout<<"  filemask -d -i secret.txt.fm -r\n";
    cout<<"\n";
    cout<<"  # 使用 ChaCha20 + 掩码40 批量加密目录\n";
    cout<<"  filemask -i ./docs -a 3 -m 40 -o ./encrypted\n";
    cout<<"\n";
    cout<<"  # 使用 Enigma 机加密\n";
    cout<<"  filemask -i secret.txt -a 7 -m 0\n";
    cout<<"============================================================\n";
}

int main(int argc, char** argv){
    if(argc==1){ usage(); return 0; }
    string inpath_str;
    int mask_type = 1;
    int algorithm = 8;
    int threads = 1;
    fs::path outdir = fs::path(".\\opt");
    bool decrypt=false;
    bool recovery_mode=false;
    string keyhex;
    for(int i=1;i<argc;i++){
        string a = argv[i];
        if(a=="-i" && i+1<argc) inpath_str = argv[++i];
        else if(a=="-m" && i+1<argc) mask_type = stoi(argv[++i]);
        else if((a=="-a" || a=="-e") && i+1<argc) algorithm = stoi(argv[++i]);
        else if(a=="-t" && i+1<argc) threads = stoi(argv[++i]);
        else if(a=="-o" && i+1<argc) outdir = argv[++i];
        else if(a=="-d") decrypt = true;
        else if(a=="-k" && i+1<argc) keyhex = argv[++i];
        else if(a=="-r") recovery_mode = true;
        else if(a=="-h") { usage(); return 0; }
        else { cerr<<"Unknown arg: "<<a<<"\n"; usage(); return 1; }
    }
    g_key_type = algorithm;
    g_recovery_mode = recovery_mode;

    if(!keyhex.empty()){
        string s = keyhex;
        if(s.rfind("k-",0)==0 || s.rfind("K-",0)==0) s = s.substr(2);
        if(s.rfind("0x",0)==0 || s.rfind("0X",0)==0) s = s.substr(2);
        if(s.size() % 2 != 0){ cerr<<"Key hex must have even length\n"; return 1; }
        g_key.clear();
        for(size_t i=0;i<s.size(); i+=2){
            unsigned int byte=0; sscanf(s.substr(i,2).c_str(), "%x", &byte);
            g_key.push_back((unsigned char)byte);
        }

        g_has_key = true;
        if(g_key.size() != 32){
            cerr<<"Key must be 64 hex characters (32 bytes)\n"; return 1;
        }
    }
    if(inpath_str.empty()){ cerr<<"-i required\n"; return 1; }
    fs::path inpath(inpath_str);
    if(!fs::exists(inpath)){ cerr<<"Input not exist\n"; return 1; }
    vector<fs::path> files;
    if(fs::is_directory(inpath)){
        for(auto &p: fs::recursive_directory_iterator(inpath)){
            if(fs::is_regular_file(p)) files.push_back(p.path());
        }
    } else files.push_back(inpath);
    fs::create_directories(outdir);
    int rc = 0;

    vector<string> recovery_keys;
    if(decrypt && recovery_mode){
        ifstream fin("recovery.txt");
        if(!fin.is_open()){
            cerr<<"未找到 recovery.txt 文件\n";
            return 1;
        }
        string line;
        while(getline(fin, line)){
            if(!line.empty()) recovery_keys.push_back(line);
        }
        fin.close();
        if(recovery_keys.empty()){
            cerr<<"recovery.txt 中无有效密钥\n";
            return 1;
        }
        cout<<"[恢复模式] 从 recovery.txt 加载 "<<recovery_keys.size()<<" 个密钥\n";
    }

    for(auto &f: files){
        if(decrypt){
            if(recovery_mode){
                bool found = false;
                for(size_t ki=0; ki<recovery_keys.size(); ki++){
                    string &kstr = recovery_keys[ki];
                    string s = kstr;
                    if(s.rfind("k-",0)==0 || s.rfind("K-",0)==0) s = s.substr(2);
                    if(s.rfind("0x",0)==0 || s.rfind("0X",0)==0) s = s.substr(2);
                    if(s.size() != 64) continue;
                    g_key.clear();
                    for(size_t i=0;i<s.size(); i+=2){
                        unsigned int byte=0; sscanf(s.substr(i,2).c_str(), "%x", &byte);
                        g_key.push_back((unsigned char)byte);
                    }
                    g_has_key = true;
                    cout<<"  尝试密钥 "<<(ki+1)<<"/"<<recovery_keys.size()<<": ";
                    for(int i=0;i<8;i++) printf("%02X", g_key[i]);
                    cout<<"...\n";
                    int res = process_decrypt_file(f, outdir);
                    if(res == 0){
                        cout<<"  [成功] 密钥匹配!\n";
                        found = true;
                        break;
                    }
                }
                if(!found){
                    cerr<<"  [失败] recovery.txt 中没有匹配的密钥\n";
                    rc |= 1;
                }
            } else {
                rc |= process_decrypt_file(f, outdir);
            }
        } else {
            rc |= process_encrypt_file(f, outdir, mask_type);
        }
    }
    return rc;
}
