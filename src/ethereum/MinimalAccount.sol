// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;


import {IAccount} from "lib/account-abstraction/contracts/interfaces/IAccount.sol";
import {PackedUserOperation} from "lib/account-abstraction/contracts/interfaces/PackedUserOperation.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {SIG_VALIDATION_FAILED, SIG_VALIDATION_SUCCESS} from "lib/account-abstraction/contracts/core/Helpers.sol";
import {IEntryPoint} from "lib/account-abstraction/contracts/interfaces/IEntryPoint.sol";
/**
 * 1.账户抽象目的
    这是一个智能合约钱包实现
    允许用户使用更灵活的方式来控制他们的资产
    支持更高级的功能，如批量交易、支付gas费等

  2.主要组件
    继承了 IAccount 接口和 Ownable 合约
    与 EntryPoint 合约进行交互，这是 ERC-4337 标准中的核心合约
*/

contract MinimalAccount is IAccount, Ownable {
    /*//////////////////////////////////////////////////////////////
                                 ERRORS
    //////////////////////////////////////////////////////////////*/
    error MinimalAccount__NotFromEntryPoint();
    error MinimalAccount__NotFromEntryPointOrOwner();
    error MinimalAccount__CallFailed(bytes);

    /*//////////////////////////////////////////////////////////////
                            STATE VARIABLES
    //////////////////////////////////////////////////////////////*/
    IEntryPoint private immutable i_entryPoint;
    /*//////////////////////////////////////////////////////////////
                               MODIFIERS
    //////////////////////////////////////////////////////////////*/
    modifier requireFromEntryPoint() {
        if (msg.sender != address(i_entryPoint)) {
            revert MinimalAccount__NotFromEntryPoint();
        }
        _;
    }

    modifier requireFromEntryPointOrOwner() {
        if (msg.sender != address(i_entryPoint) && msg.sender != owner()) {
            revert MinimalAccount__NotFromEntryPointOrOwner();
        }
        _;
    }
      /*//////////////////////////////////////////////////////////////
                               FUNCTIONS
    //////////////////////////////////////////////////////////////*/
    constructor(address entryPoint) Ownable(msg.sender) {
        i_entryPoint = IEntryPoint(entryPoint);
    }

    receive() external payable {}

    /*//////////////////////////////////////////////////////////////
                           EXTERNAL FUNCTIONS
    //////////////////////////////////////////////////////////////*/

   

    // A signature is valid, if it's the MinimalAccount owner
    /*
     1.验证用户操作 
        验证用户发起的操作是否合法
        检查签名是否来自账户所有者
        处理预付款机制   
    */
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        requireFromEntryPoint
        returns (uint256 validationData)
    {
        validationData = _validateSignature(userOp, userOpHash);
        // _validateNonce()
        _payPrefund(missingAccountFunds);
    }

     /*
    2.执行交易
        允许合约执行任意调用
        只能由 EntryPoint 或账户所有者调用
        可以发送 ETH 和调用其他合约
    */
    /**
     * 
     * @param dest 目标合约的地址/表示要调用的合约
     * @param value 随调用一起发送的 ETH 数量，通过 {value: value} 语法指定
     * @param functionData 编码后的函数调用数据 abi.encodeWithSelector() 包含函数选择器和参数
     */
    function execute(address dest, uint256 value, bytes calldata functionData) external requireFromEntryPointOrOwner {
        (bool success, bytes memory result) = dest.call{value: value}(functionData);
        if (!success) {
            revert MinimalAccount__CallFailed(result);
        }
    }


      /*//////////////////////////////////////////////////////////////
                           INTERNAL FUNCTIONS
    //////////////////////////////////////////////////////////////*/
    // EIP-191 version of the signed hash
    /**
     * 
     * @param userOp 用户操作数据，包含签名等信息
     * @param userOpHash 用户操作的哈希值，需要验证的内容
     */
    function _validateSignature(PackedUserOperation calldata userOp, bytes32 userOpHash)
        internal
        view
        returns (uint256 validationData)
    {   
        //1.创建以太坊签名消息哈希
        // 使用 OpenZeppelin 的 MessageHashUtils 库
        // 将原始消息哈希转换为符合 EIP-191 标准的以太坊签名消息格式
        // 会在消息前添加 "\x19Ethereum Signed Message:\n32" 前缀

        bytes32 ethSignedMessageHash = MessageHashUtils.toEthSignedMessageHash(userOpHash);

        //2.恢复签名者地址
        // 使用 OpenZeppelin 的 ECDSA 库
        // 从签名和消息哈希中恢复出签名者的地址
        // 使用椭圆曲线数字签名算法(ECDSA)进行恢复
        address signer = ECDSA.recover(ethSignedMessageHash, userOp.signature);

        //3.验证签名者
        if (signer != owner()) {
            return SIG_VALIDATION_FAILED;
        }
        return SIG_VALIDATION_SUCCESS;
    }
    /**
     * 
     * @param missingAccountFunds 表示需要预付的资金金额，当值为 0 时，表示不需要预付款
     * 这个函数是账户抽象（AA）中处理预付款机制的关键部分：
     * 预付款目的
     * 用于支付交易的 gas 费用
     * 确保用户操作有足够的资金支持
     * 是 ERC-4337 标准中的重要组成部分
     */
    function _payPrefund(uint256 missingAccountFunds) internal {
        if (missingAccountFunds != 0) {
            (bool success,) = payable(msg.sender).call{value: missingAccountFunds, gas: type(uint256).max}("");
            (success);
        }
    }

    /*//////////////////////////////////////////////////////////////
                                GETTERS
    //////////////////////////////////////////////////////////////*/
    function getEntryPoint() external view returns (address) {
        return address(i_entryPoint);
    }
} 
