#include <gmpxx.h>
#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <random>

//fucntion to return a random prime from GMP
mpz_class randomPrime(gmp_randstate_t state, int bits) 
{
    mpz_class x;
    mpz_urandomb(x.get_mpz_t(), state, bits);
    mpz_setbit(x.get_mpz_t(), bits - 1);
    mpz_setbit(x.get_mpz_t(), bits - 2);
    mpz_nextprime(x.get_mpz_t(), x.get_mpz_t());
    return x;
}

//Key struct with flags on whether it is loaded
struct Key 
{
    bool loaded = false;
    bool isPrivate = false;
    mpz_class n, e, d;

    // The exponent this key uses for encryption/decryption
    const mpz_class &exponent() const { return isPrivate ? d : e; }
};

//RSA key generation, should produce the three values needed for later public and private key generation
void generateKeys(mpz_class &e, mpz_class &d, mpz_class &n, int bits) {
    //initialize the GMP state
    gmp_randstate_t state;
    gmp_randinit_mt(state);

    //random seeding sequence
    std::random_device rd;
    mpz_class seed = 0;
    for (int i = 0; i < 8; i++)
        seed = (seed << 32) | mpz_class(static_cast<unsigned long>(rd()));
    gmp_randseed(state, seed.get_mpz_t());

    mpz_class p, q, phi, g;
    //set e variable to 65537
    e = 65537;
    while (p == q || g != 1)
    {
        p = randomPrime(state, bits / 2);
        q = randomPrime(state, bits / 2);
        phi = (p - 1) * (q - 1);
        mpz_gcd(g.get_mpz_t(), e.get_mpz_t(), phi.get_mpz_t());
    }
    //had to add this for it to run
    gmp_randclear(state);

    n = p * q;
    // d such that e*d = 1 (mod phi)
    //inverse modulus function
    mpz_invert(d.get_mpz_t(), e.get_mpz_t(), phi.get_mpz_t());
}


//create a private key and save it to a file.
bool generatePrivateKey(const std::string &filename, int bits, Key &out) {
    Key k;
    generateKeys(k.e, k.d, k.n, bits);
    k.loaded = true;
    k.isPrivate = true;

    std::ofstream f(filename);
    if (!f) return false;
    f << "RSA-PRIVATE " << k.n.get_str(16) << " "<< k.e.get_str(16) << " " << k.d.get_str(16) << "\n";

    out = k;
    return true;
}

//create a public key from a private key file and save it.
bool createPublicFromPrivate(const std::string &privFile, const std::string &pubFile) {
    std::ifstream in(privFile);
    if (!in) return false;

    std::string tag, ns, es, ds;
    if (!(in >> tag >> ns >> es >> ds) || tag != "RSA-PRIVATE") return false;

    std::ofstream out(pubFile);
    if (!out) return false;
    out << "RSA-PUBLIC " << ns << " " << es << "\n";
    return true;
}

//converts to byte measurement of key
size_t blockSize(const Key &key) 
{
    return (mpz_sizeinbase(key.n.get_mpz_t(), 2) - 1) / 8;
}


//load a key (public or private) from a file.
bool loadKey(const std::string &filename, Key &key) {
    std::ifstream in(filename);
    if (!in) return false;

    std::string tag, s;
    in >> tag;
    Key k;

    if (tag == "RSA-PRIVATE") 
    {
        //set_str sets large number to base 16 in this case
        if (!(in >> s)) return false;
        k.n.set_str(s, 16);
        if (!(in >> s)) return false;
        k.e.set_str(s, 16);
        if (!(in >> s)) return false;
        k.d.set_str(s, 16);
        k.isPrivate = true;
    } 
    else if (tag == "RSA-PUBLIC") 
    {
        if (!(in >> s)) return false;
        k.n.set_str(s, 16);
        if (!(in >> s)) return false;
        k.e.set_str(s, 16);
        k.isPrivate = false;
    } 
    else
    {
        return false;
    }
    k.loaded = true;
    key = k;
    return true;
}

bool encryptFile(const Key &key, const std::string &inFile, const std::string &outFile) 
{
    size_t block = blockSize(key);
    if (block == 0) { std::cerr << "Key too small.\n"; return false; }

    std::ifstream in(inFile, std::ios::binary);
    std::ofstream out(outFile);
    if (!in || !out) return false;

    std::vector<unsigned char> buf(block);
    while (in.read(reinterpret_cast<char *>(buf.data()), block)) 
    {
        mpz_class m, c;
        mpz_import(m.get_mpz_t(), in.gcount(), 1, 1, 0, 0, buf.data());   // bytes -> integer
        mpz_powm(c.get_mpz_t(), m.get_mpz_t(), key.exponent().get_mpz_t(), key.n.get_mpz_t());    // c = m^exp mod n
        out << c.get_str(16) << "\n";
    }
    return true;
}

bool decryptFile(const Key &key, const std::string &inFile, const std::string &outFile) 
{
    std::ifstream in(inFile);
    std::ofstream out(outFile, std::ios::binary);
    if (!in || !out) return false;

    std::string line;
    while (std::getline(in, line)) 
    {
        if (line.empty()) continue;

        mpz_class c, m;
        if (mpz_set_str(c.get_mpz_t(), line.c_str(), 16) != 0) 
        {
            std::cerr << "Bad ciphertext line.\n";
            return false;
        }
        mpz_powm(m.get_mpz_t(), c.get_mpz_t(), key.exponent().get_mpz_t(), key.n.get_mpz_t());    // m = c^exp mod n

        // A wrong key can produce a number as large as n, so size by the value
        std::vector<unsigned char> buf((mpz_sizeinbase(m.get_mpz_t(), 2) + 7) / 8);
        size_t count = 0;
        mpz_export(buf.data(), &count, 1, 1, 0, 0, m.get_mpz_t());        // integer -> bytes
        out.write(reinterpret_cast<char *>(buf.data()), count);
    }
    return true;
}

int main() 
{
    Key key;
    int choice = 0;

    //set up the menu for program
    do {
        std::cout << "\n=== RSA Tool (GMP) ===\n";
        std::cout << "1. Generate private key (save to file)\n"
                "2. Create public key from private key file\n"
                "3. Load key from file\n"
                "4. Encrypt text file with current key\n"
                "5. Decrypt text file with current key\n"
                "0. Quit\n"
                "Choice: ";
        if (!(std::cin >> choice)) break;

        std::string a, b;
        switch (choice) {
        case 1: {
            int bits;
            std::cout << "Key size in bits (e.g. 2048, minimum 512): ";
            if (!(std::cin >> bits) || bits < 512) {
                std::cin.clear(); std::cin.ignore(10000, '\n');
                std::cout << "Invalid key size.\n";
                break;
            }
            std::cout << "Private key filename: ";
            std::cin >> a;
            std::cout << "Generating " << bits << "-bit key...\n";
            if (generatePrivateKey(a, bits, key))
                std::cout << "Private key saved to " << a << " and loaded.\n";
            else
                std::cout << "Could not write file.\n";
            break;
        }
        case 2:
            std::cout << "Private key file to read: ";
            std::cin >> a;
            std::cout << "Public key filename to write: ";
            std::cin >> b;
            std::cout << (createPublicFromPrivate(a, b)
                         ? "Public key saved.\n"
                         : "Failed (bad/missing private key file).\n");
            break;
        case 3:
            std::cout << "Key file to load: ";
            std::cin >> a;
            std::cout << (loadKey(a, key) ? "Key loaded.\n" : "Failed to load key (bad/missing file).\n");
            break;
        case 4:
        case 5:
            if (!key.loaded) 
            {
                std::cout << "Load or generate a key first.\n";
                break;
            }
            std::cout << "Input file: ";
            std::cin >> a;
            std::cout << "Output file: ";
            std::cin >> b;
            if (choice == 4)
                std::cout << (encryptFile(key, a, b) ? "Encrypted.\n" : "Encryption failed.\n");
            else
                std::cout << (decryptFile(key, a, b) ? "Decrypted.\n" : "Decryption failed.\n");
            break;
        case 0:
            break;
        default:
            std::cout << "Invalid choice.\n";
        }
    } 
    while (choice != 0);

    return 0;
}