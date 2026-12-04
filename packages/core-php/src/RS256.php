<?php
declare(strict_types=1);
namespace OpenPasskey;
class RS256 {
    public static function verify(string $coseKeyData,string $authData,string $clientDataJSON,string $signature): void {
        $key=CborDecoder::decode($coseKeyData);
        Cose::validatePublicKey($coseKeyData);
        if (($key[3]??null)!==-257) throw new WebAuthnException('unsupported_cose_algorithm');
        $rsa=self::tlv(0x30,self::integer($key[-1]).self::integer($key[-2]));
        $spki=self::tlv(0x30,hex2bin('300d06092a864886f70d0101010500').self::tlv(3,"\0".$rsa));
        $pem="-----BEGIN PUBLIC KEY-----\n".chunk_split(base64_encode($spki),64,"\n")."-----END PUBLIC KEY-----\n";
        if (openssl_verify($authData.hash('sha256',$clientDataJSON,true),$signature,$pem,OPENSSL_ALGO_SHA256)!==1) throw new WebAuthnException('signature_invalid');
    }
    private static function integer(string $v): string { return self::tlv(2,(ord($v[0])&128)?"\0".$v:$v); }
    private static function tlv(int $tag,string $v): string {
        $n=strlen($v); $len=$n<128?chr($n):($n<=255?"\x81".chr($n):"\x82".pack('n',$n));
        return chr($tag).$len.$v;
    }
}
