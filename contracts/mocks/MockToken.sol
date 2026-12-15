// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

import "@openzeppelin/contracts/token/ERC20/ERC20.sol";

/**
 * @title MockToken
 * @author Zaid Nilawfer — ChainGuard Framework
 * @notice Simple ERC-20 token for testing AI-agent interactions through
 *         ChainGuard.  Deploys with 1 000 000 tokens minted to the deployer
 *         and exposes an unrestricted `mint` function for test flexibility.
 * @dev Used in ChainGuard integration tests to simulate token transfers,
 *      approvals, and swaps that the PolicyEnforcer validates.
 */
contract MockToken is ERC20 {
    /**
     * @notice Deploy the token with an initial supply of 1 000 000 MOCK.
     */
    constructor() ERC20("Mock Token", "MOCK") {
        _mint(msg.sender, 1_000_000 * 10 ** decimals());
    }

    /**
     * @notice Mint arbitrary tokens to an address (unrestricted for testing).
     * @param _to     Recipient address.
     * @param _amount Number of tokens to mint (in smallest unit).
     */
    function mint(address _to, uint256 _amount) external {
        _mint(_to, _amount);
    }
}
