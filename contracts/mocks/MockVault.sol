// SPDX-License-Identifier: MIT
pragma solidity ^0.8.26;

/**
 * @title MockVault
 * @author Zaid Nilawfer — ChainGuard Framework
 * @notice Simulates a DeFi vault that an AI agent might interact with.
 *         Accepts native ETH deposits and allows withdrawals, providing a
 *         realistic target for ChainGuard policy enforcement testing.
 * @dev Tracks per-user balances and a global `totalDeposits` counter.
 *      Used in evaluation scenarios to demonstrate how prompt injection
 *      attacks attempt to drain vault funds.
 */
contract MockVault {
    /// @notice Per-user deposited balance in wei.
    mapping(address => uint256) public balances;

    /// @notice Sum of all deposited ETH currently held by the vault.
    uint256 public totalDeposits;

    /// @notice Emitted when a user deposits ETH into the vault.
    /// @param user   The depositor's address.
    /// @param amount The amount of ETH deposited (in wei).
    event Deposited(address indexed user, uint256 amount);

    /// @notice Emitted when a user withdraws ETH from the vault.
    /// @param user   The withdrawer's address.
    /// @param amount The amount of ETH withdrawn (in wei).
    event Withdrawn(address indexed user, uint256 amount);

    /**
     * @notice Deposit native ETH into the vault.
     * @dev The caller's balance is credited and `totalDeposits` is incremented.
     */
    function deposit() external payable {
        require(msg.value > 0, "Must deposit > 0");
        balances[msg.sender] += msg.value;
        totalDeposits += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    /**
     * @notice Withdraw ETH from the caller's vault balance.
     * @param _amount The amount of ETH to withdraw (in wei).
     */
    function withdraw(uint256 _amount) external {
        require(balances[msg.sender] >= _amount, "Insufficient balance");
        balances[msg.sender] -= _amount;
        totalDeposits -= _amount;
        payable(msg.sender).transfer(_amount);
        emit Withdrawn(msg.sender, _amount);
    }

    /**
     * @notice Query a user's current vault balance.
     * @param _user The address to query.
     * @return The user's deposited balance in wei.
     */
    function getBalance(address _user) external view returns (uint256) {
        return balances[_user];
    }
}
