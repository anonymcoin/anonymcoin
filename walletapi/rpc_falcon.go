package walletapi

import (
	"context"
	"encoding/hex"
	"fmt"

	"github.com/intel-go/fastjson"
	"github.com/osamingo/jsonrpc"
	"github.com/romana/rlog"
)

// Wallet RPC methods for Falcon-512 message signing / identity (see
// falcon.go). Params/result types are defined locally in walletapi
// instead of the structures package, so existing RPC is untouched.
// Falcon signatures are for identity/messages only, never consensus
// transaction signatures.
//
// Methods:
//   falcon_address  {}                                        -> {address, public_key}
//   falcon_sign     {message}                                 -> {signature, public_key, address}
//   falcon_verify   {public_key, message, signature}          -> {valid}
// All keys/signatures are hex; message is a UTF-8 string.

type FalconAddress_Params struct {
}

type FalconAddress_Result struct {
	Address   string `json:"address"`    // "falcon512:<sha256 fingerprint hex>"
	PublicKey string `json:"public_key"` // 897-byte public key, hex
}

type FalconAddress_Handler struct {
	r *RPCServer
}

func (h FalconAddress_Handler) ServeJSONRPC(c context.Context, params *fastjson.RawMessage) (interface{}, *jsonrpc.Error) {
	address, publicKeyHex, err := h.r.w.FalconAddress()
	if err != nil {
		return nil, &jsonrpc.Error{Code: -2, Message: err.Error()}
	}
	return FalconAddress_Result{Address: address, PublicKey: publicKeyHex}, nil
}

type FalconSign_Params struct {
	Message string `json:"message"`
}

type FalconSign_Result struct {
	Signature string `json:"signature"`  // 666-byte padded signature, hex
	PublicKey string `json:"public_key"` // 897-byte public key, hex
	Address   string `json:"address"`
}

type FalconSign_Handler struct {
	r *RPCServer
}

func (h FalconSign_Handler) ServeJSONRPC(c context.Context, params *fastjson.RawMessage) (interface{}, *jsonrpc.Error) {
	var p FalconSign_Params
	if errp := jsonrpc.Unmarshal(params, &p); errp != nil {
		rlog.Errorf("Could not parse falcon_sign json, err %s\n", errp)
		return nil, &jsonrpc.Error{Code: -2, Message: fmt.Sprintf("Could not parse falcon_sign json, err %s", errp)}
	}
	signature, publicKey, err := h.r.w.FalconSign([]byte(p.Message))
	if err != nil {
		return nil, &jsonrpc.Error{Code: -2, Message: err.Error()}
	}
	return FalconSign_Result{
		Signature: hex.EncodeToString(signature),
		PublicKey: hex.EncodeToString(publicKey),
		Address:   "falcon512:" + FalconFingerprint(publicKey),
	}, nil
}

type FalconVerify_Params struct {
	PublicKey string `json:"public_key"`
	Message   string `json:"message"`
	Signature string `json:"signature"`
}

type FalconVerify_Result struct {
	Valid bool `json:"valid"`
}

type FalconVerify_Handler struct {
	r *RPCServer
}

func (h FalconVerify_Handler) ServeJSONRPC(c context.Context, params *fastjson.RawMessage) (interface{}, *jsonrpc.Error) {
	var p FalconVerify_Params
	if errp := jsonrpc.Unmarshal(params, &p); errp != nil {
		rlog.Errorf("Could not parse falcon_verify json, err %s\n", errp)
		return nil, &jsonrpc.Error{Code: -2, Message: fmt.Sprintf("Could not parse falcon_verify json, err %s", errp)}
	}
	publicKey, err := hex.DecodeString(p.PublicKey)
	if err != nil {
		return nil, &jsonrpc.Error{Code: -2, Message: fmt.Sprintf("Invalid public_key hex: %s", err)}
	}
	signature, err := hex.DecodeString(p.Signature)
	if err != nil {
		return nil, &jsonrpc.Error{Code: -2, Message: fmt.Sprintf("Invalid signature hex: %s", err)}
	}
	return FalconVerify_Result{Valid: FalconVerify(publicKey, []byte(p.Message), signature)}, nil
}
