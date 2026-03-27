#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <time.h>
#include <assert.h>
#include <cstring>
#include <vector>
#include <stdexcept>
#include <cstdarg>

#include "sgx_dcap_quoteverify.h"

namespace Hex {

        char ChFromHex(uint8_t v)
        {
                return v + ((v < 10) ? '0' : ('a' - 10));
        }

        uint8_t Ch2Hex(uint8_t c)
        {
                if (c >= 'a' && c <= 'f')
                        return 0xa + (c - 'a');

                if (c >= 'A' && c <= 'F')
                        return 0xa + (c - 'A');

                return c - '0';
        }

        void PrintNoZTerm(const uint8_t* pDst, uint32_t nDst, char* sz)
        {
                for (uint32_t i = 0; i < nDst; i++)
                {
                        sz[i * 2] = ChFromHex(pDst[i] >> 4);
                        sz[i * 2 + 1] = ChFromHex(pDst[i] & 0xf);
                }
        }

        static const uint32_t s_Block = 256;

        void PrintBlockToFile(const uint8_t* pDst, uint32_t nDst, FILE* pf)
        {
                assert(nDst <= s_Block);
                char szBuf[s_Block * 2];

                PrintNoZTerm(pDst, nDst, szBuf);
                fwrite(szBuf, 1, nDst * 2, pf);
        }


        void PrintToFile(const uint8_t* pDst, uint32_t nDst, FILE* pf)
        {
                const uint32_t nBlock = 256;
                char szBuf[nBlock*2 /* + 1 */];

                while (nDst > s_Block)
                {
                        PrintBlockToFile(pDst, s_Block, pf);
                        pDst += s_Block;
                        nDst -= s_Block;
                }

                PrintBlockToFile(pDst, nDst, pf);
        }

        uint32_t Scan(uint8_t* pDst, const char* sz, uint32_t nTxtLen)
        {
                uint32_t ret = 0;
                for (; ret < nTxtLen; ret++)
                {
                        uint8_t x = Ch2Hex(sz[ret]);
                        if (x > 0xf)
                                break;

                        if (1 & ret)
                                *pDst++ |= x;
                        else
                                *pDst = (x << 4);
                }

                return ret;
        }


}

void SerializeCollateral(std::vector<uint8_t>& ret, const uint8_t* pColl, uint32_t nColl)
{
        if (nColl < sizeof(sgx_ql_qve_collateral_t))
                return;

        const auto* p_ql_col = reinterpret_cast<const sgx_ql_qve_collateral_t*>(pColl);
        
        uint32_t size_extra = p_ql_col->pck_crl_issuer_chain_size
                + p_ql_col->root_ca_crl_size
                + p_ql_col->pck_crl_size
                + p_ql_col->tcb_info_issuer_chain_size
                + p_ql_col->tcb_info_size
                + p_ql_col->qe_identity_issuer_chain_size
                + p_ql_col->qe_identity_size;

        if (nColl < sizeof(sgx_ql_qve_collateral_t) + size_extra)
                return;

#pragma pack (push, 1)
        struct QlQveCollateral {
                uint32_t tee_type;
                uint32_t pck_crl_issuer_chain_size;
                uint32_t root_ca_crl_size;
                uint32_t pck_crl_size;
                uint32_t tcb_info_issuer_chain_size;
                uint32_t tcb_info_size;
                uint32_t qe_identity_issuer_chain_size;
                uint32_t qe_identity_size;
        };
#pragma pack (pop)
                    
        
        uint32_t out_size = sizeof(QlQveCollateral) + size_extra;

        ret.resize(out_size);
        auto& x = *reinterpret_cast<QlQveCollateral*>(&ret.front());

        x.tee_type = p_ql_col->tee_type;
        x.pck_crl_issuer_chain_size = p_ql_col->pck_crl_issuer_chain_size;
        x.root_ca_crl_size = p_ql_col->root_ca_crl_size;
        x.pck_crl_size = p_ql_col->pck_crl_size;
        x.tcb_info_issuer_chain_size = p_ql_col->tcb_info_issuer_chain_size;
        x.tcb_info_size = p_ql_col->tcb_info_size;
        x.qe_identity_issuer_chain_size = p_ql_col->qe_identity_issuer_chain_size;
        x.qe_identity_size = p_ql_col->qe_identity_size;

        uint32_t offs = sizeof(QlQveCollateral);
        
        memcpy(&ret.front() + offs, p_ql_col->pck_crl_issuer_chain, x.pck_crl_issuer_chain_size);
        offs += x.pck_crl_issuer_chain_size;

        memcpy(&ret.front() + offs, p_ql_col->root_ca_crl, x.root_ca_crl_size);
        offs += x.root_ca_crl_size;
        
        memcpy(&ret.front() + offs, p_ql_col->pck_crl, x.pck_crl_size);
        offs += x.pck_crl_size;
        
        memcpy(&ret.front() + offs, p_ql_col->tcb_info_issuer_chain, x.tcb_info_issuer_chain_size);
        offs += x.tcb_info_issuer_chain_size;
        
        memcpy(&ret.front() + offs, p_ql_col->tcb_info, x.tcb_info_size);
        offs += x.tcb_info_size;

        memcpy(&ret.front() + offs, p_ql_col->qe_identity_issuer_chain, x.qe_identity_issuer_chain_size);
        offs += x.qe_identity_issuer_chain_size;

        memcpy(&ret.front() + offs, p_ql_col->qe_identity, x.qe_identity_size);
        offs += x.qe_identity_issuer_chain_size;
}

#pragma pack (push, 1)

struct tdx_quote_hdr_t {
        uint16_t version;
        uint16_t key_type;
        uint32_t tee_type;
        uint32_t reserved;
        uint8_t qe_vendor_id[16];
        uint8_t user_data[20];
};

struct tdx_quote_t {
        tdx_quote_hdr_t header;
        uint8_t tcb_svn [16];
        uint8_t mr_seam [48];
        uint8_t mr_signer_seam [48];
        uint8_t seam_attributes [8];
        uint8_t td_attributes [8];
        uint8_t xfam [8];
        uint8_t mr_td [48];
        uint8_t mr_config_id [48];
        uint8_t mr_owner [48];
        uint8_t mr_config [48];
        uint8_t rtmr0 [48];
        uint8_t rtmr1 [48];
        uint8_t rtmr2 [48];
        uint8_t rtmr3 [48];
        uint8_t report_data [64];
        uint32_t signature_len;
};
    
#pragma pack (pop)

struct JsonObj
{
        bool m_NonEmpty = false;

        JsonObj()
        {
                printf("{");
        }

        ~JsonObj()
        {
                printf("}");
        }

        struct Quotes
        {
                Quotes()
                {
                        printf("\"");
                }
                ~Quotes()
                {
                        printf("\"");
                }
        };

        void Value(int n, const char* fmt = nullptr)
        {
                Quotes q;
                printf(fmt ? fmt : "%d", n);
        }

        void ValueHex(const uint8_t* p, uint32_t n)
        {
                Quotes q;
                Hex::PrintToFile(p, n, stdout);
        }

        template <uint32_t n>
        void Value(const uint8_t (&p)[n], const char*)
        {
                ValueHex(p, n);
        }

        void AddElement(const char* sz)
        {
                if (m_NonEmpty)
                        printf(",");
                else
                        m_NonEmpty = true;
                        
                printf(" \"%s\": ", sz);
        }

        template <typename T>
        void AddField(const char* szField, const T& val, const char* fmt = nullptr)
        {
                AddElement(szField);
                Value(val, fmt);
        }
};

void ThrowF(const char* fmt, ...)
{
    char buf[0x400];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);

    throw std::runtime_error(buf);    
}

struct MemSlice
{
    const uint8_t* m_p;
    uint32_t m_n;

    void EnsureHave(uint32_t n)
    {
        if  (n > m_n)
            ThrowF("Underflow: need %u, have %u", n, m_n);
    }

    const uint8_t* Skip(uint32_t n)
    {
        EnsureHave(n);

        auto pRet = m_p;
        m_p += n;
        m_n -= n;

        return pRet;
    }

    template <typename T>
    const T& Skip_As()
    {
        return *(const T*) Skip(sizeof(T));
    }
};

uint8_t DecodeB64Char(char ch)
{
    if ((ch >= 'A') && (ch <= 'Z'))
        return static_cast<uint8_t>(ch - 'A');

    if ((ch >= 'a') && (ch <= 'z'))
        return static_cast<uint8_t>(26 + ch - 'a');

    if ((ch >= '0') && (ch <= '9'))
        return static_cast<uint8_t>(52 + ch - '0');

    switch (ch)
    {
    case '+':
        return 62;

    case '/':
        return 63;
    }

    return 64; // invalid
}

std::vector<uint8_t> DecodeB64FromCert(const char* sz, uint32_t nLen)
{
    std::vector<uint8_t> vRet;
    uint32_t nPhase = 0;

    for (uint32_t i = 0; i < nLen; i++)
    {
        char ch = sz[i];
        uint8_t val = DecodeB64Char(ch);

        if (val == 64)
        {
            if ('\n' == ch)
                continue;

            if ('=' == ch)
                break;

            ThrowF("invalid b64 char: %c", ch);
        }

        switch (nPhase)
        {
        case 0:
            vRet.push_back(val << 2);
            nPhase = 1;
            break;

        case 1:
            vRet.back() |= (val >> 4);
            vRet.push_back(val << 4);
            nPhase = 2;
            break;

        case 2:
            vRet.back() |= (val >> 2);
            vRet.push_back(val << 6);
            nPhase = 3;
            break;

        case 3:
            vRet.back() |= val;
            nPhase = 0;
        }
    }

    return vRet;
}

MemSlice FindAsn1Value(MemSlice inp, const uint8_t* pOid, uint32_t nOid)
{
    MemSlice ret = { 0, 0 };

    const auto* pBlock = (const uint8_t*) memmem(inp.m_p, inp.m_n, pOid, nOid);
    if (!pBlock)
        return ret;

    inp.Skip((uint32_t) (nOid + (pBlock - inp.m_p)));

    inp.Skip(1); // Tag 0x04

    uint32_t nFieldLen = *inp.Skip(1);

    if (0x80 & nFieldLen)
    {
        auto nLenLen = 0x7f & nFieldLen;
        nFieldLen = 0;

        while (nLenLen--)
        {
            nFieldLen <<= 8;
            nFieldLen |= *inp.Skip(1);
        }
    }

    ret.m_p = inp.Skip(nFieldLen);
    ret.m_n = nFieldLen;

    return ret;

}

bool FindMachineId(MemSlice& ms)
{
    const auto& ql_auth = ms.Skip_As<sgx_ql_auth_data_t>();
    ms.Skip(ql_auth.size);

    const auto& ql_cert = ms.Skip_As<sgx_ql_certification_data_t>();
    ms.EnsureHave(ql_cert.size);
    ms.m_n = ql_cert.size;

    static const char szMrk0[] = "-----BEGIN CERTIFICATE-----";
    static const char szMrk1[] = "-----END CERTIFICATE-----";

    auto sz0 = strstr((const char*) ms.m_p, szMrk0);
    auto sz1 = strstr((const char*) ms.m_p, szMrk1);
    if (!(sz0 && sz1) || (sz0 > sz1))
        return false; // can't find leaf certificate

    auto szCert = sz0 + sizeof(szMrk0) - 1;
    auto nCert = (uint32_t) (sz1 - szCert);
    auto vCert = DecodeB64FromCert(szCert, nCert);
    if (vCert.empty())
        return false; // decoded cert is empty

    static const uint8_t ppid_oid[] = {
        0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF8, 0x4D, 0x01, 0x0D, 0x01,
    };

    ms.m_p = &vCert.front();
    ms.m_n = (uint32_t) vCert.size();
    ms = FindAsn1Value(ms, ppid_oid, sizeof(ppid_oid));

    if (!ms.m_p)
        return false; // cert has no ppid

    static const uint8_t ppid_inner_oid[] = {
        0x06, 0x0A, 0x2A, 0x86, 0x48, 0x86, 0xF8, 0x4D, 0x01, 0x0D, 0x01, 0x01
    };
    
    ms = FindAsn1Value(ms, ppid_inner_oid, sizeof(ppid_inner_oid));
    return !!ms.m_p;
}

int main(int argc, char *argv[])
{
        if (argc < 2)
        {
                printf("Quote missing\n");
                return 1;
        }

	auto szQuote = argv[1];
	auto nLenQuote = strlen(szQuote);
	auto nQuote = nLenQuote / 2;

	if (!nQuote)
	{
                printf("Quote is empty\n");
                return 1;
 	}

        JsonObj obj0;
        obj0.AddElement("collateral");

	std::vector<uint8_t> vQuote, vColl;
	vQuote.resize(nQuote);

	nLenQuote = Hex::Scan(&vQuote.front(), szQuote, nLenQuote);
	nQuote = nLenQuote / 2;

	uint32_t nColl = 0;
	uint8_t* pColl = nullptr;

	auto res = tee_qv_get_collateral(&vQuote.front(), nQuote, &pColl, &nColl);
        if (pColl)
        {
                {
                        JsonObj::Quotes q1;

                        SerializeCollateral(vColl, pColl, nColl);
                        if (!vColl.empty())
                                Hex::PrintToFile(&vColl.front(), (uint32_t) vColl.size(), stdout);
                }

                {
                        obj0.AddElement("status");
                        JsonObj obj1;

                        uint32_t nExpStatus = 0;
                        sgx_ql_qv_result_t qvRes = SGX_QL_QV_RESULT_UNSPECIFIED;
                        auto tNow = time(nullptr);
                        res = sgx_qv_verify_quote(&vQuote.front(), nQuote, (const sgx_ql_qve_collateral_t*) pColl, tNow, &nExpStatus, &qvRes, nullptr, 0, nullptr);
                
                        if (SGX_QL_SUCCESS == res)
                        {
                                obj1.AddField("result", qvRes);
                                obj1.AddField("exp_status", nExpStatus);
        
                        }
                        else
                                obj1.AddField("error", res);
                }

                if (nQuote >= sizeof(tdx_quote_hdr_t))
                {
                        MemSlice ms;
                        ms.m_p = &vQuote.front();
                        ms.m_n = nQuote;

                        const tdx_quote_hdr_t& hdr = *reinterpret_cast<const tdx_quote_hdr_t*>(&vQuote.front());

                        obj0.AddElement("quote");
                        JsonObj obj1;

                        obj1.AddField("version", hdr.version);
                        obj1.AddField("tee_type", hdr.tee_type, "%08x");

                        bool bFindMachineId = false;

                        switch (hdr.version)
                        {
                        case 3:
                                {
                                        const auto& q = ms.Skip_As<sgx_quote_t>();
                                        ms.EnsureHave(q.signature_len);
                                        ms.m_n = q.signature_len;

                                        ms.Skip_As<sgx_ql_ecdsa_sig_data_t>();
                                        bFindMachineId = true;
                                }

                                break;

                        case 4:
                                if ((0x81 == hdr.tee_type) && (nQuote >= sizeof(tdx_quote_t)))
                                {
                                        const auto& quote = ms.Skip_As<tdx_quote_t>();

                                        obj1.AddField("tcb_svn", quote.tcb_svn);
                                        obj1.AddField("mr_seam", quote.mr_seam);
                                        obj1.AddField("mr_signer_seam", quote.mr_signer_seam);
                                        obj1.AddField("td_attributes", quote.td_attributes);
                                        obj1.AddField("xfam", quote.xfam);
                                        obj1.AddField("mr_td", quote.mr_td);
                                        obj1.AddField("mr_config_id", quote.mr_config_id);
                                        obj1.AddField("mr_owner", quote.mr_owner);
                                        obj1.AddField("mr_config", quote.mr_config);
                                        obj1.AddField("rtmr0", quote.rtmr0);
                                        obj1.AddField("rtmr1", quote.rtmr1);
                                        obj1.AddField("rtmr2", quote.rtmr2);
                                        obj1.AddField("rtmr3", quote.rtmr3);
                                        obj1.AddField("report_data", quote.report_data);

                                        ms.EnsureHave(quote.signature_len);
                                        ms.m_n = quote.signature_len;

                                        ms.Skip(sizeof(sgx_ql_ecdsa_sig_data_t) + 6);
                                        bFindMachineId = true;
                                }
                                break;

                        }


                        if (bFindMachineId && FindMachineId(ms))
                        {
                                obj1.AddElement("machine_id");
                                obj1.ValueHex(ms.m_p, ms.m_n);
                        }

                        
                }
         
                tee_qv_free_collateral(pColl);
        }
        else
        {
                JsonObj obj1;
                obj1.AddElement("error");
                obj1.Value(res);
        }

 	
        return 0;
}

