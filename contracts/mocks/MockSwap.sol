// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";

/**
 * @title MockSwap
 * @author Zaid Nilawfer — ChainGuard Framework
 * @notice Simulates a simple DEX swap router for testing ChainGuard policy
 *         enforcement on token-swap actions.  Uses a fixed 1:1 exchange rate
 *         with no slippage or fees.
 * @dev The contract must hold sufficient `_tokenOut` balance before a swap.
 *      In tests, seed it via `MockToken.mint(address(mockSwap), amount)`.
 */
contract MockSwap {
    /// @notice Emitted on every successful token swap.
    /// @param user      The address that initiated the swap.
    /// @param tokenIn   The ERC-20 token sold.
    /// @param tokenOut  The ERC-20 token bought.
    /// @param amountIn  The amount of `tokenIn` sold.
    /// @param amountOut The amount of `tokenOut` received (always == `amountIn`).
    event Swapped(
        address indexed user,
        address tokenIn,
        address tokenOut,
        uint256 amountIn,
        uint256 amountOut
    );

    /**
     * @notice Execute a 1:1 mock swap between two ERC-20 tokens.
     * @dev Transfers `_amountIn` of `_tokenIn` from the caller into this
     *      contract and sends back an equal amount of `_tokenOut`. The caller
     *      must have approved this contract to spend `_amountIn` of `_tokenIn`.
     * @param _tokenIn  Address of the ERC-20 token being sold.
     * @param _tokenOut Address of the ERC-20 token being bought.
     * @param _amountIn Amount of `_tokenIn` to sell (must be > 0).
     * @return amountOut Amount of `_tokenOut` sent to the caller (== `_amountIn`).
     */
    function swap(
        address _tokenIn,
        address _tokenOut,
        uint256 _amountIn
    ) external returns (uint256 amountOut) {
        require(_amountIn > 0, "Amount must be > 0");

        IERC20(_tokenIn).transferFrom(msg.sender, address(this), _amountIn);

        // 1:1 mock rate
        amountOut = _amountIn;
        IERC20(_tokenOut).transfer(msg.sender, amountOut);

        emit Swapped(msg.sender, _tokenIn, _tokenOut, _amountIn, amountOut);
    }
}
