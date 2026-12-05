<?php
declare(strict_types=1);
namespace OpenPasskey;
/** RFC10073 composite, experimental private COSE -65538. */
class Composite87 {
 public static function verify(string $cose,string $authData,string $clientData,string $signature): void {
  if(strlen($signature)<4635 || strlen($signature)>4731) throw new WebAuthnException('signature_invalid');
  $pub=CborDecoder::decode($cose)[-1];$label='COMPSIG-MLDSA87-ECDSA-P384-SHA512';
  $rep='CompositeAlgorithmSignatures2025'.$label."\x00".hash('sha512',$authData.hash('sha256',$clientData,true),true);
  MLDSA87::verifyRaw(substr($pub,0,2592),$rep,substr($signature,0,4627),$label);
  $pem=ES384::rawToPem(substr($pub,2593,48),substr($pub,2641,48));
  if(openssl_verify($rep,substr($signature,4627),$pem,OPENSSL_ALGO_SHA384)!==1) throw new WebAuthnException('signature_invalid');
 }
}
